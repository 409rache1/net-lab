#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"
#include "udp.h"

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    // Step1: 检查数据包长度
    if (buf->len < sizeof(ip_hdr_t)) {
        return;
    }
    
    // Step2: 进行报头检测
    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;
    if (hdr->version != IP_VERSION_4 || 
        swap16(hdr->total_len16) > buf->len) {
        return;
    }
    
    // Step3: 校验头部校验和
    uint16_t saved_checksum = hdr->hdr_checksum16;
    hdr->hdr_checksum16 = 0;
    uint16_t calc_checksum = checksum16((uint16_t *)buf->data, sizeof(ip_hdr_t));
    
    // 关键：直接比较，不需要 swap16
    if (saved_checksum != calc_checksum) {
        hdr->hdr_checksum16 = saved_checksum;  // 恢复原值
        return;
    }
    hdr->hdr_checksum16 = saved_checksum;  // 恢复原值
    
    // Step4: 对比目的 IP 地址
    if (memcmp(hdr->dst_ip, net_if_ip, NET_IP_LEN) != 0) {
        return;
    }
    
    // Step5: 去除填充字段
    if (buf->len > swap16(hdr->total_len16)) {
        buf_remove_padding(buf, buf->len - swap16(hdr->total_len16));
    }
    
    // Step6: 去掉 IP 报头
    buf_remove_header(buf, sizeof(ip_hdr_t));
    
    // Step7: 向上层传递数据包
    if (net_in(buf, hdr->protocol, hdr->src_ip) != 0) {
        // 重新添加IP头部
        buf_add_header(buf, sizeof(ip_hdr_t));
        icmp_unreachable(buf, hdr->src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}
/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, 
                     int id, uint16_t offset, int mf) {
    // Step1: 添加IP头部空间
    buf_add_header(buf, sizeof(ip_hdr_t));
    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;

    // Step2: 填写IP头部各字段
    hdr->version = IP_VERSION_4;
    hdr->hdr_len = sizeof(ip_hdr_t) / IP_HDR_LEN_PER_BYTE; // 20/4=5
    hdr->tos = 0;
    hdr->total_len16 = swap16(buf->len); // 总长度（头部+数据）
    hdr->id16 = swap16(id);
    
    hdr->flags_fragment16 = swap16((mf ? IP_MORE_FRAGMENT : 0) | offset);
    
    hdr->ttl = 64;
    hdr->protocol = protocol;
    memcpy(hdr->src_ip, net_if_ip, NET_IP_LEN);
    memcpy(hdr->dst_ip, ip, NET_IP_LEN);

    // Step3: 计算并填写校验和（先清零）
    hdr->hdr_checksum16 = 0;
    hdr->hdr_checksum16 = checksum16((uint16_t*)hdr, sizeof(ip_hdr_t));
    // 注意：不要对checksum使用swap16，checksum16返回的就是网络字节序

    // Step4: 通过ARP层发送
    arp_out(buf, ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {
    // 最大负载大小
    size_t max_payload = ETHERNET_MAX_TRANSPORT_UNIT - sizeof(ip_hdr_t);
    static int id = 0;

    if (buf->len <= max_payload) {
        // 无需分片，直接发送
        ip_fragment_out(buf, ip, protocol, id, 0, 0);
    } else {
        // 需要分片
        uint16_t offset = 0;  // 字节偏移
        buf_t ip_buf;
        
        // 保存原始数据指针和长度
        uint8_t *original_data = buf->data;
        size_t original_len = buf->len;
        
        while (original_len > 0) {
            // 计算当前分片的数据长度
            size_t fragment_size = (original_len > max_payload) ? max_payload : original_len;
            
            // 初始化分片缓冲区
            // 注意：buf_init 使用栈上预分配的 payload 数组，不需要 free
            if (buf_init(&ip_buf, fragment_size) != 0) {
                // 初始化失败，可能是请求的长度太大
                return;
            }
            
            // 拷贝数据
            memcpy(ip_buf.data, original_data, fragment_size);
            
            // 计算片偏移（以8字节为单位）
            uint16_t fragment_offset = offset / IP_HDR_OFFSET_PER_BYTE;
            
            // 确定是否为最后一个分片
            int mf = (original_len > max_payload) ? 1 : 0;
            
            // 发送分片
            ip_fragment_out(&ip_buf, ip, protocol, id, fragment_offset, mf);
            
            // 更新指针和长度
            original_data += fragment_size;
            original_len -= fragment_size;
            offset += fragment_size;
            
            // 关键：这里不需要 free，因为数据在栈上的 payload 数组中
            // ip_buf 是局部变量，函数返回时会自动销毁
        }
    }
    
    // 递增ID
    id++;
}
/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}