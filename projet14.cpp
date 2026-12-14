// PROJET N°14 - Mini-Wireshark - 1er Code
// Auteure : Mariame Diallo
// Style cours : class avec private / public comme drone

#include <pcap.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <string>
using namespace std;

#pragma comment(lib, "wpcap.lib")
#pragma comment(lib, "ws2_32.lib")

class Analyseur {
private:
    string nomInterface;
    pcap_t* handle;
    int compteur;

public:
    Analyseur(string nom) : nomInterface(nom), handle(nullptr), compteur(0) {}

    ~Analyseur() {
        if (handle) pcap_close(handle);
    }

    void afficherInformations() const {
        cout << "Analyseur: " << nomInterface << "\n";
        cout << "Paquets captures: " << compteur << "\n";
    }

    bool ouvrir() {
        char errbuf[PCAP_ERRBUF_SIZE];
        handle = pcap_open_live(nomInterface.c_str(), 65536, 1, 1000, errbuf);
        if (!handle) {
            cout << "[ERREUR] Impossible d'ouvrir : " << errbuf << "\n";
            return false;
        }
        cout << "[OK] Capture ouverte sur : " << nomInterface << "\n";
        return true;
    }

    void demarrer() {
        cout << "\n=== CAPTURE EN COURS (Ctrl+C) ===\n";
        pcap_loop(handle, 0, traiterPaquet, (unsigned char*)this);
    }

    static void traiterPaquet(unsigned char* user, const struct pcap_pkthdr* h, const unsigned char* pkt) {
        Analyseur* moi = (Analyseur*)user;
        moi->compteur++;
        cout << "\n--- Paquet n" << moi->compteur << " | " << h->len << " octets ---\n";
        unsigned char* macSrc = (unsigned char*)(pkt + 6);
        unsigned char* macDst = (unsigned char*)pkt;
        printf("MAC: %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X\n",
            macSrc[0], macSrc[1], macSrc[2], macSrc[3], macSrc[4], macSrc[5],
            macDst[0], macDst[1], macDst[2], macDst[3], macDst[4], macDst[5]);
        unsigned short type = (pkt[12] << 8) | pkt[13];
        if (type != 0x0800) { cout << "(ARP ou autre)\n"; return; }
        unsigned int ipSrc = *(unsigned int*)(pkt + 14 + 12);
        unsigned int ipDst = *(unsigned int*)(pkt + 14 + 16);
        in_addr a1, a2; a1.s_addr = ipSrc; a2.s_addr = ipDst;
        int proto = pkt[14 + 9];
        cout << "IP: " << inet_ntoa(a1) << " -> " << inet_ntoa(a2) << " | Proto: " << proto;
        int ihl = (pkt[14] & 0x0F) * 4;
        if (proto == 6) {
            int sport = (pkt[14 + ihl] << 8) | pkt[14 + ihl + 1];
            int dport = (pkt[14 + ihl + 2] << 8) | pkt[14 + ihl + 3];
            cout << " (TCP)\nPorts: " << sport << " -> " << dport;
            if (dport == 80) cout << " | HTTP";
            else if (dport == 443 || sport == 443) cout << " | HTTPS";
            else if (dport == 53 || sport == 53) cout << " | DNS";
            cout << "\n";
        } else if (proto == 17) {
            int sport = (pkt[14 + ihl] << 8) | pkt[14 + ihl + 1];
            int dport = (pkt[14 + ihl + 2] << 8) | pkt[14 + ihl + 3];
            cout << " (UDP)\nPorts: " << sport << " -> " << dport << "\n";
        } else if (proto == 1) cout << " (ICMP) Ping\n";
        else cout << "\n";
    }
};

int main() {
    WSADATA w; WSAStartup(MAKEWORD(2, 2), &w);
    char err[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;
    pcap_findalldevs(&alldevs, err);
    int i = 0;
    for (pcap_if_t* d = alldevs; d; d = d->next)
        cout << "[" << i++ << "] " << d->name << " - " << (d->description ? d->description : "") << "\n";
    cout << "Choisis le numero: "; int n; cin >> n;
    pcap_if_t* d = alldevs; for (int k = 0; k < n && d; k++) d = d->next;
    string dev = d->name;
    pcap_freealldevs(alldevs);
    Analyseur monAnalyseur(dev);
    if (monAnalyseur.ouvrir()) {
        monAnalyseur.demarrer();
        monAnalyseur.afficherInformations();
    }
    return 0;
}