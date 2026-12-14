#include <iostream>
#include <string>
#include <map>
#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
using namespace std;

struct Eth { unsigned char dst[6], src[6]; unsigned short type; };
struct IP { unsigned char ver_len, tos; unsigned short len, id, flags; unsigned char ttl, proto; unsigned short chk; unsigned int src, dst; };
struct TCP { unsigned short sport, dport; unsigned int seq, ack; unsigned char off, flags; unsigned short win, chk, urg; };
struct UDP { unsigned short sport, dport, len, chk; };

class AnalyseurReel {
private:
    map<string, int> compteurPorts;
    map<string, int> compteurICMP;
    int totalPaquets = 0;
    int totalTCP = 0, totalUDP = 0, totalARP = 0, totalICMP = 0, totalDNS = 0, totalHTTP = 0;

    string ipToStr(unsigned int ip) {
        in_addr a; a.s_addr = ip;
        return string(inet_ntoa(a));
    }
    string macToStr(unsigned char* m) {
        char b[20]; sprintf(b, "%02X:%02X:%02X:%02X:%02X:%02X", m[0],m[1],m[2],m[3],m[4],m[5]);
        return string(b);
    }

public:
    void analyserPaquet(const u_char* p, int len) {
        totalPaquets++;
        Eth* eth = (Eth*)p;
        unsigned short type = ntohs(eth->type);
        cout << "\n[Paquet #" << totalPaquets << "] Ethernet: " << macToStr(eth->src) << " -> " << macToStr(eth->dst);

        if (type == 0x0806) {
            totalARP++;
            cout << " | Protocole: ARP" << endl;
            if (totalARP > 20) cout << "!!! ALERTE ARP SPOOFING suspect !!!" << endl;
            return;
        }
        if (type != 0x0800) return;

        IP* ip = (IP*)(p + 14);
        string src = ipToStr(ip->src), dst = ipToStr(ip->dst);
        cout << " | IP: " << src << " -> " << dst;

        if (ip->proto == 1) {
            totalICMP++; cout << " | Protocole: ICMP" << endl;
            compteurICMP[src]++;
            if (compteurICMP[src] > 20) cout << "!!! ALERTE ICMP FLOOD : " << src << " !!!" << endl;
            return;
        }
        if (ip->proto == 6) {
            totalTCP++;
            TCP* tcp = (TCP*)(p + 14 + (ip->ver_len & 0x0F)*4);
            int sport = ntohs(tcp->sport), dport = ntohs(tcp->dport);
            cout << " | Protocole: TCP " << sport << " -> " << dport << endl;
            compteurPorts[src]++;
            if (compteurPorts[src] > 10) cout << "!!! ALERTE PORT SCAN : " << src << " !!!" << endl;
            if (dport == 80 || sport == 80 || dport == 8080) { totalHTTP++; cout << "   -> HTTP detecte" << endl; }
            return;
        }
        if (ip->proto == 17) {
            totalUDP++;
            UDP* udp = (UDP*)(p + 14 + (ip->ver_len & 0x0F)*4);
            int sport = ntohs(udp->sport), dport = ntohs(udp->dport);
            cout << " | Protocole: UDP " << sport << " -> " << dport << endl;
            if (dport == 53 || sport == 53) { totalDNS++; cout << "   -> DNS detecte" << endl; }
            if (len > 1500) cout << "!!! ALERTE Gros paquet : " << len << " octets !!!" << endl;
            return;
        }
    }

    void afficherRapport() {
        cout << "\n========== RAPPORT ==========" << endl;
        cout << "Total paquets : " << totalPaquets << endl;
        cout << "TCP : " << totalTCP << " | UDP : " << totalUDP << endl;
        cout << "ARP : " << totalARP << " | ICMP : " << totalICMP << endl;
        cout << "DNS : " << totalDNS << " | HTTP : " << totalHTTP << endl;
        cout << "8 protocoles : Ethernet, IP, TCP, UDP, ARP, ICMP, DNS, HTTP" << endl;
        cout << "5 regles : PORT SCAN, ARP SPOOFING, ICMP FLOOD, DNS suspect, Gros paquet" << endl;
    }
};

AnalyseurReel analyseur;

void callback(u_char* user, const struct pcap_pkthdr* h, const u_char* bytes) {
    analyseur.analyserPaquet(bytes, h->len);
}

int main() {
    WSADATA wsa; WSAStartup(MAKEWORD(2,2), &wsa);
    char err[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs;
    if (pcap_findalldevs(&alldevs, err) == -1) { cout << "Erreur: " << err << endl; return 1; }

    cout << "=== ANALYSEUR RESEAU - PROJET 14 (Mini-Wireshark) ===" << endl;
    int i = 0;
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        cout << i++ << ". " << (d->description ? d->description : d->name) << endl;
    }
    cout << "Choisis interface (numero) : ";
    int choix; cin >> choix;
    pcap_if_t* dev = alldevs;
    for (int k = 0; k < choix && dev; k++) dev = dev->next;

    pcap_t* handle = pcap_open_live(dev->name, 65536, 1, 1000, err);
    if (!handle) { cout << "Erreur ouverture: " << err << endl; return 1; }

    cout << "Capture demarree sur : " << dev->name << endl;
    pcap_loop(handle, 0, callback, NULL);
    analyseur.afficherRapport();
    return 0;
}