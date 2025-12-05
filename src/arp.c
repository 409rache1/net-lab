#include "arp.h"

#include "ethernet.h"
#include "net.h"

#include <stdio.h>
#include <string.h>
/**
 * @brief 初始的arp包
 *
 */
static const arp_pkt_t arp_init_pkt = {
    .hw_type16 = swap16(ARP_HW_ETHER),
    .pro_type16 = swap16(NET_PROTOCOL_IP),
    .hw_len = NET_MAC_LEN,
    .pro_len = NET_IP_LEN,
    .sender_ip = NET_IF_IP,
    .sender_mac = NET_IF_MAC,
    .target_mac = {0}};

/**
 * @brief arp地址转换表，<ip,mac>的容器
 *
 */
map_t arp_table;

/**
 * @brief arp buffer，<ip,buf_t>的容器
 *
 */
map_t arp_buf;

/**
 * @brief 打印一条arp表项
 *
 * @param ip 表项的ip地址
 * @param mac 表项的mac地址
 * @param timestamp 表项的更新时间
 */
void arp_entry_print(void *ip, void *mac, time_t *timestamp) {
    printf("%s | %s | %s\n", iptos(ip), mactos(mac), timetos(*timestamp));
}

/**
 * @brief 打印整个arp表
 *
 */
void arp_print() {
    printf("===ARP TABLE BEGIN===\n");
    map_foreach(&arp_table, arp_entry_print);
    printf("===ARP TABLE  END ===\n");
}

/**
 * @brief 发送一个arp请求
 *
 * @param target_ip 想要知道的目标的ip地址
 */
void arp_req(uint8_t *target_ip) {
    // 初始化发送缓冲区
    buf_init(&txbuf, sizeof(arp_pkt_t));
    
    // 添加ARP包头
    arp_pkt_t *arp_pkt = (arp_pkt_t *)txbuf.data;
    
    // 复制初始ARP包模板
    memcpy(arp_pkt, &arp_init_pkt, sizeof(arp_pkt_t));
    
    // 设置操作类型为ARP请求
    arp_pkt->opcode16 = swap16(ARP_REQUEST);
    
    // 设置目标IP地址
    memcpy(arp_pkt->target_ip, target_ip, NET_IP_LEN);
    
    // 目标MAC地址为全0（ARP请求等待目标填充）
    memset(arp_pkt->target_mac, 0, NET_MAC_LEN);
    
    // 通过以太网广播发送ARP请求
    uint8_t broadcast_mac[NET_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    ethernet_out(&txbuf, broadcast_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 发送一个arp响应
 *
 * @param target_ip 目标ip地址
 * @param target_mac 目标mac地址
 */
void arp_resp(uint8_t *target_ip, uint8_t *target_mac) {
    // 初始化发送缓冲区
    buf_init(&txbuf, sizeof(arp_pkt_t));
    
    // 添加ARP包头
    arp_pkt_t *arp_pkt = (arp_pkt_t *)txbuf.data;
    
    // 复制初始ARP包模板
    memcpy(arp_pkt, &arp_init_pkt, sizeof(arp_pkt_t));
    
    // 设置操作类型为ARP响应
    arp_pkt->opcode16 = swap16(ARP_REPLY);
    
    // 设置目标IP和MAC地址
    memcpy(arp_pkt->target_ip, target_ip, NET_IP_LEN);
    memcpy(arp_pkt->target_mac, target_mac, NET_MAC_LEN);
    
    // 通过以太网单播发送ARP响应
    ethernet_out(&txbuf, target_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void arp_in(buf_t *buf, uint8_t *src_mac) {
    // 检查数据包长度
    if (buf->len < sizeof(arp_pkt_t)) {
        return; // 数据包不完整，丢弃
    }
    
    arp_pkt_t *arp_pkt = (arp_pkt_t *)buf->data;
    
    // 检查ARP包的有效性
    if (swap16(arp_pkt->hw_type16) != ARP_HW_ETHER ||
        swap16(arp_pkt->pro_type16) != NET_PROTOCOL_IP ||
        arp_pkt->hw_len != NET_MAC_LEN ||
        arp_pkt->pro_len != NET_IP_LEN) {
        return; // 不符合协议规定，丢弃
    }
    
    // 获取操作类型（转换为本地字节序）
    uint16_t opcode = swap16(arp_pkt->opcode16);
    
    // 更新ARP表：记录发送方的IP-MAC映射
    map_set(&arp_table, arp_pkt->sender_ip, arp_pkt->sender_mac);
    
    // 检查是否有等待此IP的数据包
    buf_t *cache_buf = map_get(&arp_buf, arp_pkt->sender_ip);
    if (cache_buf != NULL) {
        // 有缓存数据包，发送出去
        ethernet_out(cache_buf, arp_pkt->sender_mac, NET_PROTOCOL_IP);
        map_delete(&arp_buf, arp_pkt->sender_ip);
    } else if (opcode == ARP_REQUEST) {
        // 如果是ARP请求，且目标IP是本机，则发送响应
        if (memcmp(arp_pkt->target_ip, net_if_ip, NET_IP_LEN) == 0) {
            arp_resp(arp_pkt->sender_ip, arp_pkt->sender_mac);
        }
    }
}

/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param ip 目标ip地址
 */
void arp_out(buf_t *buf, uint8_t *ip) {
    // 在ARP表中查找目标IP对应的MAC地址
    uint8_t *mac = map_get(&arp_table, ip);
    
    if (mac != NULL) {
        // 找到MAC地址，直接通过以太网发送
        ethernet_out(buf, mac, NET_PROTOCOL_IP);
    } else {
        // 没有找到MAC地址，需要先发送ARP请求
        buf_t *cache_buf = map_get(&arp_buf, ip);
        
        if (cache_buf == NULL) {
            map_set(&arp_buf, ip, buf);
            
            // 发送ARP请求解析目标IP
            arp_req(ip);
        }
        // 如果已有缓存，说明ARP请求已发送，正在等待响应
        // 当前数据包可以丢弃（或实现更高级的队列机制）
    }
}

/**
 * @brief 初始化arp协议
 *
 */
void arp_init() {
    map_init(&arp_table, NET_IP_LEN, NET_MAC_LEN, 0, ARP_TIMEOUT_SEC, NULL, NULL);
    map_init(&arp_buf, NET_IP_LEN, sizeof(buf_t), 0, ARP_MIN_INTERVAL, NULL, buf_copy);
    net_add_protocol(NET_PROTOCOL_ARP, arp_in);
    arp_req(net_if_ip);
}