#include "icmp.h"

#include "ip.h"
#include "net.h"

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    // Step1: 初始化并封装数据
    buf_t txbuf;
    
    // 初始化发送缓冲区，大小与请求包相同
    if (buf_init(&txbuf, req_buf->len) != 0) {
        return;  // 初始化失败
    }
    
    // 复制整个请求包的数据
    memcpy(txbuf.data, req_buf->data, req_buf->len);
    
    // 获取ICMP头部指针
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)txbuf.data;
    
    // Step2: 填写校验和
    
    // 将类型改为回显应答
    icmp_hdr->type = ICMP_TYPE_ECHO_REPLY;
    
    // 代码为0（回显应答）
    icmp_hdr->code = 0;
    
    // 标识符和序列号保持不变（直接复制请求包的）
    // icmp_hdr->id 和 icmp_hdr->seq 已经通过memcpy复制
    
    // 先将校验和字段清零
    icmp_hdr->checksum16 = 0;
    
    // 计算整个ICMP数据包的校验和
    icmp_hdr->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);
    
    // Step3: 发送数据报
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    // Step1: 报头检测
    // 检查数据包长度是否至少为ICMP头部长度（8字节）
    if (buf->len < sizeof(icmp_hdr_t)) {
        return;  // 数据包太短，丢弃
    }
    
    icmp_hdr_t *hdr = (icmp_hdr_t *)buf->data;
    
    // Step2: 查看ICMP类型
    // 注意：这里只处理回显请求（ping请求）
    // 实验指导要求重点关注是否为回显请求类型
    if (hdr->type == ICMP_TYPE_ECHO_REQUEST) {
        // Step3: 回送回显应答
        icmp_resp(buf, src_ip);
    }
    
    // 其他类型的ICMP报文
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    // Step1: 初始化并填写报头
    
    // ICMP不可达报文的结构：
    // ICMP头部(8字节) + 原始IP数据报的IP头部(20字节) + 原始IP数据报的前8字节数据
    size_t icmp_unreachable_len = sizeof(icmp_hdr_t) + sizeof(ip_hdr_t) + 8;
    
    buf_t txbuf;
    if (buf_init(&txbuf, icmp_unreachable_len) != 0) {
        return;  // 初始化失败
    }
    
    // 获取ICMP头部指针
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)txbuf.data;
    
    // 填写ICMP头部
    icmp_hdr->type = ICMP_TYPE_UNREACH;  // 类型：目的不可达
    icmp_hdr->code = code;  // 代码：协议不可达(2)或端口不可达(3)
    
    // 标识符和序列号在ICMP差错报文中通常为0
    icmp_hdr->id16 = 0;
    icmp_hdr->seq16 = 0;
    
    // 校验和先填0，后面计算
    icmp_hdr->checksum16 = 0;
    
    // Step2: 填写数据与校验和
    
    // 数据部分：原始IP数据报的IP头部 + 原始IP数据报的前8字节数据
    uint8_t *data_ptr = txbuf.data + sizeof(icmp_hdr_t);
    
    // 复制原始IP数据报的IP头部（20字节）
    if (recv_buf->len >= sizeof(ip_hdr_t)) {
        memcpy(data_ptr, recv_buf->data, sizeof(ip_hdr_t));
    } else {
        // 如果原始数据包不够长，只复制实际有的部分
        memcpy(data_ptr, recv_buf->data, recv_buf->len);
    }
    
    // 复制原始IP数据报的前8字节数据（紧接IP头部的数据）
    data_ptr += sizeof(ip_hdr_t);
    
    // 计算可以复制的数据长度
    size_t data_to_copy = 8;
    if (recv_buf->len > sizeof(ip_hdr_t)) {
        // 确保不超过实际数据长度
        size_t available_data = recv_buf->len - sizeof(ip_hdr_t);
        if (available_data < data_to_copy) {
            data_to_copy = available_data;
        }
        memcpy(data_ptr, recv_buf->data + sizeof(ip_hdr_t), data_to_copy);
    }
    
    // 计算ICMP报文的校验和（包括头部和数据）
    icmp_hdr->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);
    
    // Step3: 发送数据报
    
    // 注意：ICMP不可达报文的目标IP是原始数据包的源IP
    // 从原始数据包的IP头部中获取源IP
    
    ip_hdr_t *original_ip_hdr = (ip_hdr_t *)recv_buf->data;
    uint8_t dst_ip[NET_IP_LEN];
    memcpy(dst_ip, original_ip_hdr->src_ip, NET_IP_LEN);
    
    // 发送ICMP不可达报文
    ip_out(&txbuf, dst_ip, NET_PROTOCOL_ICMP);
}


/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}