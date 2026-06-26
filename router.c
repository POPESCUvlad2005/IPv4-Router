#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <string.h>
#include <arpa/inet.h>

struct trie_node {
    struct trie_node *left;  // bit 0
    struct trie_node *right; // bit 1
    struct route_table_entry *entry;
};

struct arp_cache_entry {
    uint32_t ip;
    uint8_t mac[6];
};

struct waiting_packet {
    char *buf;
    size_t len;
    int interface;
    uint32_t next_hop;
};
void swap_mac_addres(uint8_t *mac1, uint8_t *mac2) {
    uint8_t tmp[6];
    memcpy(tmp, mac1, 6);
    memcpy(mac1, mac2, 6);
    memcpy(mac2, tmp, 6);
}

struct route_table_entry *get_entry_recursive(struct trie_node *node, uint32_t ip, int bit_pos) {
    // Base case: nod NULL sau s-au terminat biții
    if (node == NULL || bit_pos < 0) {
        return NULL;
    }
    
    struct route_table_entry *best = NULL;
    
    // Verific dacă nodul curent are o rută validă
    if (node->entry != NULL) {
        best = node->entry;
    }
    
    // Merg recursiv pe baza bitului curent
    int bit = (ip >> bit_pos) & 1;
    struct route_table_entry *next = NULL;
    
    if (bit == 0) {
        next = get_entry_recursive(node->left, ip, bit_pos - 1);
    } else {
        next = get_entry_recursive(node->right, ip, bit_pos - 1);
    }
    
    // Returnez cea mai bună rută găsită (longest prefix match)
    return (next != NULL) ? next : best;
}

struct route_table_entry *get_entry(struct trie_node *root, uint32_t ip_dest) {
    uint32_t ip = ntohl(ip_dest);
    return get_entry_recursive(root, ip, 31);
}

void insert_recursive(struct trie_node **node, uint32_t prefix, uint32_t mask, 
                      struct route_table_entry *route, int bit_pos) {
    // Opresc recursia cand ajung la biti nesemnificativi
    if (bit_pos < 0 || !((mask >> bit_pos) & 1)) {
        if (*node == NULL) {
            *node = calloc(1, sizeof(struct trie_node));
        }
        (*node)->entry = route;
        return;
    }
    
    // Creez nod daca nu exista
    if (*node == NULL) {
        *node = calloc(1, sizeof(struct trie_node));
    }
    
    // Extragu bitul si merg stanga (0) sau dreapta (1)
    int bit = (prefix >> bit_pos) & 1;
    
    if (bit == 0) {
        insert_recursive(&(*node)->left, prefix, mask, route, bit_pos - 1);
    } else {
        insert_recursive(&(*node)->right, prefix, mask, route, bit_pos - 1);
    }
}

void send_arp_reply(struct ether_hdr *eth_hdr, struct arp_hdr *arp_hdr, size_t interface) {
    uint8_t sender_mac[6];
    uint32_t sender_ip = arp_hdr->sprotoa;
    
    memcpy(sender_mac, arp_hdr->shwa, 6);
    uint8_t temp[6];
    memcpy(temp, eth_hdr->ethr_shost, 6);
    get_interface_mac(interface, eth_hdr->ethr_shost);  // source = router MAC
    memcpy(eth_hdr->ethr_dhost, temp, 6);  // destination = sender MAC
    
    arp_hdr->opcode = htons(2);
    get_interface_mac(interface, arp_hdr->shwa);  // sender's hw addr = router's MAC
    memcpy(arp_hdr->thwa, sender_mac, 6);  // target's hw addr = sender's MAC
    
    arp_hdr->sprotoa = inet_addr(get_interface_ip(interface));
    arp_hdr->tprotoa = sender_ip;
    
    send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), (char *)eth_hdr, interface);
}
void process_arp_reply(struct arp_hdr *arp_hdr, queue *saved_packets, 
                       struct arp_cache_entry *arp_cache, int *arp_cache_len) {
    uint8_t mac[6];
    memcpy(mac, arp_hdr->shwa, 6);
    uint32_t replied_ip = arp_hdr->sprotoa;

    // Salv in cache local
    if (*arp_cache_len < 100) {
        arp_cache[*arp_cache_len].ip = replied_ip;
        memcpy(arp_cache[*arp_cache_len].mac, mac, 6);
        (*arp_cache_len)++;
    }

    // Procesez pachetele din queue (waiting_packet)
    while (!queue_empty(*saved_packets)) {
        struct waiting_packet *waiting = (struct waiting_packet *)queue_deq(*saved_packets);
        
        struct ether_hdr *eth = (struct ether_hdr *)waiting->buf;
        
        // Update MAC addresses
        memcpy(eth->ethr_dhost, mac, 6);
        get_interface_mac(waiting->interface, eth->ethr_shost);
        
        // Trimit pachetul
        send_to_link(waiting->len, waiting->buf, waiting->interface);
        
        // Elibereaza memoria
        free(waiting->buf);
        free(waiting);
    }
}

void prepare_icmp(struct icmp_hdr *icmp) {
    icmp->mtype = 0;
    icmp->mcode = 0;
    icmp->check = 0;
}

void icmp_request(char *buf, size_t len, size_t interface, struct ether_hdr *ethernet_header, struct ip_hdr *ip_header) {
    struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    
    if (icmp->mtype != 8 || icmp->mcode != 0) {
        return;
    }
    prepare_icmp(icmp);
    
    swap_mac_addres(ethernet_header->ethr_dhost, ethernet_header->ethr_shost);
    
    uint32_t sender_ip = ip_header->source_addr;
    ip_header->source_addr = ip_header->dest_addr;
    ip_header->dest_addr = sender_ip;
    ip_header->ttl = 64;
    
    ip_header->checksum = 0;
    ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));
    
    int icmp_len = ntohs(ip_header->tot_len) - sizeof(struct ip_hdr);
    icmp->check = htons(checksum((uint16_t *)icmp, icmp_len));
    
    send_to_link(len, buf, interface);
}
void icmp_err(char *buf, size_t len, size_t interface, struct ether_hdr *ethernet_header, struct ip_hdr *ip_header, uint8_t icmp_type) {
    uint8_t copy_data[sizeof(struct ip_hdr) + 8];
    memcpy(copy_data, ip_header, sizeof(struct ip_hdr) + 8);

    swap_mac_addres(ethernet_header->ethr_dhost, ethernet_header->ethr_shost);

    ip_header->tot_len = htons(2 * sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + 8);
    ip_header->proto = 1;
    ip_header->ttl = 64;
    ip_header->dest_addr = ip_header->source_addr;
    ip_header->source_addr = inet_addr(get_interface_ip(interface));
    ip_header->checksum = 0;
    ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));

    struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    icmp->mtype = icmp_type;
    icmp->mcode = 0;
    icmp->check = 0;
    memcpy((uint8_t *)icmp + sizeof(struct icmp_hdr), copy_data, sizeof(struct ip_hdr) + 8);
    icmp->check = htons(checksum((uint16_t *)icmp, sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8));

    int msg_len = sizeof(struct ether_hdr) + 2 * sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + 8;
    send_to_link(msg_len, buf, interface);
}

int main(int argc, char *argv[])
{
    char buf[MAX_PACKET_LEN];

    // Do not modify this line
    init(argv + 2, argc - 2);
    struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 80000);
    int rtable_len = read_rtable(argv[1], rtable);
    
    // Construiesc trie-ul folosind insert recursiv
    struct trie_node *trie = calloc(1, sizeof(struct trie_node));
    
    for (int i = 0; i < rtable_len; i++) {
        uint32_t mask = ntohl(rtable[i].mask);
        uint32_t prefix = ntohl(rtable[i].prefix);
        insert_recursive(&trie, prefix, mask, &rtable[i], 31);
    }
    
    // Cache local pentru ARP entries
    struct arp_cache_entry arp_cache[100];
    int arp_cache_len = 0;
    
	queue saved_packets = create_queue();
    while (1) {

        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");
        struct ether_hdr *ethernet_header = (struct ether_hdr *) buf;
        
        switch (ntohs(ethernet_header->ethr_type)) {
            case 0x806: {  // ARP
                struct arp_hdr *arp_header = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
                uint16_t arp_opcode = ntohs(arp_header->opcode);
                uint32_t my_ip = inet_addr(get_interface_ip(interface));

                if (arp_opcode == 1 && arp_header->tprotoa == my_ip) {
                    send_arp_reply(ethernet_header, arp_header, interface);
                } else if (arp_opcode == 2) {
                    process_arp_reply(arp_header, &saved_packets, arp_cache, &arp_cache_len);
                }
                continue;
            }
            
            case 0x0800: {  // IPv4
                struct ip_hdr *ip_header = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

                // verific daca pachetul este pentru router
                uint8_t router_mac[6];
                get_interface_mac(interface, router_mac);
                int is_broadcast = 1;
                for (int i = 0; i < 6; i++) {
                    if (ethernet_header->ethr_dhost[i] != 0xFF)
                    {
                        is_broadcast = 0;
                        break;
                    }
                }
                // verific: destinatia e router sau e broadcast
                if (memcmp(ethernet_header->ethr_dhost, router_mac, 6) != 0) {
                    if (!is_broadcast) {
                        //pachetul nu este pentru roter si nu e broadcast atunci ii dam drop
                        continue;
                    }
                    continue;
                }
                uint16_t copy_checksum = ip_header->checksum;
                ip_header->checksum = 0;
                uint16_t calculated = checksum((uint16_t *)ip_header, sizeof(struct ip_hdr));

                if (calculated != ntohs(copy_checksum)) {
                    // checksum invalid , dropez pachetul
                    ip_header->checksum = copy_checksum;
                    continue;
                }

                // restauez checksumul
                ip_header->checksum = copy_checksum;
                uint32_t my_ip = inet_addr(get_interface_ip(interface));
                if (ip_header->dest_addr == my_ip) {
                    if (ip_header->proto == 1) {
                        icmp_request(buf, len, interface, ethernet_header, ip_header);
                        continue;
                    }
                    continue;
                }

                // verific TTL
                if (ip_header->ttl <= 1) {
                    icmp_err(buf, len, interface, ethernet_header, ip_header, 11);
                    continue;
                }
                ip_header->ttl--;

                uint32_t dest_ip = ip_header->dest_addr;
                struct route_table_entry *best_route = get_entry(trie, dest_ip);

                if (best_route == NULL) {
                    icmp_err(buf, len, interface, ethernet_header, ip_header, 3);
                    continue;
                }
                ip_header->checksum = 0;
                ip_header->checksum = htons(checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)));

                uint32_t next_hop_ip = best_route->next_hop;
                if (next_hop_ip == 0) {
                    next_hop_ip = dest_ip;
                }
                
                // Caut în cache local
                struct arp_cache_entry *arp_entry = NULL;
                for (int i = 0; i < arp_cache_len; i++) {
                    if (arp_cache[i].ip == next_hop_ip) {
                        arp_entry = &arp_cache[i];
                        break;
                    }
                }

                if (arp_entry == NULL) {
                    struct waiting_packet *pkt = malloc(sizeof(struct waiting_packet));
                    pkt->buf = malloc(len);
                    memcpy(pkt->buf, buf, len);
                    pkt->len = len;
                    pkt->interface = best_route->interface;
                    pkt->next_hop = next_hop_ip;
                    queue_enq(saved_packets, (char *)pkt);

                    char arp_buf[sizeof(struct ether_hdr) + sizeof(struct arp_hdr)];
                    memset(arp_buf, 0, sizeof(arp_buf));

                    struct ether_hdr *eth_req = (struct ether_hdr *)arp_buf;
                    eth_req->ethr_type = htons(0x806);
                    uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
                    memcpy(eth_req->ethr_dhost, broadcast_mac, 6);
                    get_interface_mac(best_route->interface, eth_req->ethr_shost);

                    struct arp_hdr *arp_req = (struct arp_hdr *)(arp_buf + sizeof(struct ether_hdr));
                    arp_req->hw_type = htons(1);
                    arp_req->proto_type = htons(0x0800);
                    arp_req->hw_len = 6;
                    arp_req->proto_len = 4;
                    arp_req->opcode = htons(1);
                    get_interface_mac(best_route->interface, arp_req->shwa);
                    arp_req->sprotoa = inet_addr(get_interface_ip(best_route->interface));
                    memset(arp_req->thwa, 0, 6);
                    arp_req->tprotoa = next_hop_ip;

                    send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), arp_buf, best_route->interface);
                    continue;
                    
                }

                //actualizam hader-ul Ethernet si trimitem pachetul
                memcpy(ethernet_header->ethr_dhost, arp_entry->mac, 6);
                get_interface_mac(best_route->interface, ethernet_header->ethr_shost);
                send_to_link(len, buf, best_route->interface);
                        break;
            }
            
            default:
                break;
        }
    }
    free(rtable);
    return 0;
}
