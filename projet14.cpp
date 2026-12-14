// ================================================
// PROJET N°14 - Securite Reseau
// [SEC] Analyseur de paquets reseau (Mini-Wireshark)
// Auteure : Mariame Diallo
// Matricule: 664112752516
// Outil : libpcap / Npcap
// Objectif : Capturer et decoder les paquets Wi-Fi
// ================================================

#include <pcap.h>
#include <iostream>
#include <winsock2.h>
#include <ws2tcpip.h>
using namespace std;

// --- Structures pour decoder ---
// En-tete Ethernet : 14 octets
struct eth_header {
    u_char dest[6];
    u_char src[6];
    u_short type;
};

// En-tete IP : 20 octets
struct ip_header {
    u_char ver_ihl;
    u_char tos;
    u_short total_len;
    u_short id;
    u_short flags;
    u_char ttl;
    u_char proto;
    u_short checksum;
    struct in_addr src;
    struct in_addr dst;
};

int compteur = 0;

void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    compteur++;
    cout << "\n--- Paquet n°" << compteur << " | Taille = " << header->len << " octets ---" << endl;

    // 1. ETHERNET
    struct eth_header *eth = (struct eth_header*)packet;
    u_short eth_type = ntohs(eth->type);
    cout << "Ethernet type : " << hex << eth_type << dec << endl;

    // Si c'est IP (0x0800)
    if (eth_type == 0x0800) {
        struct ip_header *ip = (struct ip_header*)(packet + 14);
        cout << "IP : " << inet_ntoa(ip->src) << " -> " << inet_ntoa(ip->dst);
        cout << " | Protocole : " << (int)ip->proto;

        // 6 = TCP, 17 = UDP, 1 = ICMP
        if (ip->proto == 6) cout << " (TCP)";
        if (ip->proto == 17) cout << " (UDP)";
        if (ip->proto == 1) cout << " (ICMP)";
        cout << endl;

        int ip_len = (ip->ver_ihl & 0x0f) * 4;
        // Ports source / dest (apres IP)
        u_short src_port = ntohs(*(u_short*)(packet + 14 + ip_len));
        u_short dst_port = ntohs(*(u_short*)(packet + 14 + ip_len + 2));
        cout << "Ports : " << src_port << " -> " << dst_port;

        // Detection simple des protocoles applicatifs
        if (dst_port == 80 || src_port == 80) cout << " | HTTP";
        if (dst_port == 443 || src_port == 443) cout << " | HTTPS";
        if (dst_port == 53 || src_port == 53) cout << " | DNS";
        cout << endl;
    }
    // Si c'est ARP (0x0806)
    else if (eth_type == 0x0806) {
        cout << "Protocole : ARP - Resolution d'adresse" << endl;
    }
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs;

    // 1. Lister les interfaces
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        cout << "Erreur: " << errbuf << endl;
        return 1;
    }

    // 2. On prend la 5eme interface = Wi-Fi Intel AX201 (d'apres ton test)
    pcap_if_t *d = alldevs;
    for (int i = 0; i < 4; i++) d = d->next;

    cout << "Ouverture de : " << d->description << endl;

    // 3. Ouvrir la capture en mode promiscuous
    pcap_t *handle = pcap_open_live(d->name, 65536, 1, 1000, errbuf);
    if (handle == NULL) {
        cout << "Impossible d'ouvrir : " << errbuf << endl;
        return 1;
    }

    cout << "Capture en cours... Navigue pour voir des paquets" << endl;
    cout << "Ctrl+C pour arreter" << endl;

    // 4. Boucle de capture infinie
    pcap_loop(handle, 0, packet_handler, NULL);
    return 0;
}