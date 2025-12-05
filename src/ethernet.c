#include "ethernet.h"

#include "arp.h"
#include "driver.h"
#include "ip.h"
#include "utils.h"
/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 */
void ethernet_in(buf_t *buf) {
    // Step1: 数据长度检查
    // 如果数据长度小于以太网头部长度，说明数据包不完整，丢弃
    if (buf->len < sizeof(ether_hdr_t)) {
        return;  // 直接丢弃，不处理
    }
    
    // Step2: 解析以太网包头
    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    
    // Step3: 检查目的MAC地址
    // 以太网帧应该发给本机或广播地址才处理
    uint8_t broadcast_mac[NET_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    
    // 如果不是发给本机且不是广播地址，则丢弃
    if (memcmp(hdr->dst, net_if_mac, NET_MAC_LEN) != 0 && 
        memcmp(hdr->dst, broadcast_mac, NET_MAC_LEN) != 0) {
        return;  // 丢弃不是发给本机的帧
    }
    
    // Step4: 移除以太网包头，准备传递给上层
    buf_remove_header(buf, sizeof(ether_hdr_t));
    
    // Step5: 向上层传递数据包
    // 需要将网络字节序的协议类型转换为主机字节序
    net_protocol_t protocol = swap16(hdr->protocol16);
    net_in(buf, protocol,hdr->src);
}
/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param mac 目标MAC地址
 * @param protocol 上层协议
 */

void ethernet_out(buf_t *buf, const uint8_t *mac, net_protocol_t protocol) {
    // Step1: 数据长度检查与填充 (在添加头部之前进行！)
    if (buf->len < ETHERNET_MIN_TRANSPORT_UNIT) {
        size_t padding_len = ETHERNET_MIN_TRANSPORT_UNIT - buf->len;
        buf_add_padding(buf, padding_len);
    }
    
    // Step2: 添加以太网包头
    buf_add_header(buf, sizeof(ether_hdr_t));
    
    // Step3: 填写以太网包头信息
    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    memcpy(hdr->dst, mac, NET_MAC_LEN);
    memcpy(hdr->src, net_if_mac, NET_MAC_LEN);
    hdr->protocol16 = swap16(protocol);
    
    // Step4: 发送数据帧
    driver_send(buf);
}
/**
 * @brief 初始化以太网协议
 *
 */
void ethernet_init() {
    buf_init(&rxbuf, ETHERNET_MAX_TRANSPORT_UNIT + sizeof(ether_hdr_t));
}

/**
 * @brief 一次以太网轮询
 *
 */
void ethernet_poll() {
    if (driver_recv(&rxbuf) > 0)
        ethernet_in(&rxbuf);
}
