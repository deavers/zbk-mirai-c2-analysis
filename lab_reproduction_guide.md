# Návod na reprodukci cvičení od nuly: Statická a dynamická analýza C2 komunikace malwaru Mirai

Tento návod popisuje kompletní, bezpečný postup krok za krokem pro vybudování izolovaného virtualizovaného testbedu a zopakování celé statické i dynamické analýzy ELF vzorku rodiny **Mirai** na Linuxu (`QEMU/KVM` + `Alpine Linux` + `Ghidra` + `Wireshark` + `Suricata`).

> **Bezpečnostní upozornění:** Vzorek je skutečný škodlivý kód (botnet Mirai). Nikdy jej nespouštějte na hostitelském systému a nikdy nepřipojujte virtuální stroj s malwarem do sítě s přístupem na internet nebo do školní/firemní LAN.

---

## 0. Požadavky a instalace nástrojů (Hostitel)

Ověřte, že procesor podporuje hardwarovou virtualizaci (`egrep -c '(vmx|svm)' /proc/cpuinfo` musí vrátit hodnotu `> 0`).

### Arch Linux / EndeavourOS
```bash
sudo pacman -S --needed qemu-desktop libvirt virt-manager dnsmasq iptables-nft firewalld   ghidra wireshark-qt binutils python suricata
```

### Ubuntu / Debian
```bash
sudo apt update
sudo apt install -y qemu-kvm libvirt-daemon-system virt-manager dnsmasq iptables firewalld   wireshark binutils python3 suricata
# Ghidra: stáhněte aktuální archiv z https://ghidra-sre.org/ (vyžaduje OpenJDK 21)
```

### Povolení služeb a oprávnění uživatele
```bash
sudo systemctl enable --now libvirtd firewalld
sudo usermod -aG libvirt,kvm,wireshark "$USER"
```
*Po přidání do skupin se odhlaste a znovu přihlaste (nebo restartujte), aby Wireshark a `virt-manager` fungovaly bez `root` oprávnění.*

Stáhněte instalační ISO obraz pro oběť: **`alpine-virt-3.24.x-x86_64.iso`** (~65 MB) z [alpinelinux.org/downloads](https://alpinelinux.org/downloads/).

---

## 1. Vytvoření hermeticky izolované virtuální sítě (`virbr-mal`)

Vytvoříme virtuální síť `192.168.100.0/24` **bez elementu `<forward>`**, takže hypervizor nebude směrovat žádný provoz ven z hostitele.

1. Uložte definici sítě do souboru `malware-net.xml`:
   ```xml
   <network>
     <name>malware-net</name>
     <bridge name="virbr-mal" stp="on" delay="0"/>
     <ip address="192.168.100.1" netmask="255.255.255.0">
       <dhcp>
         <range start="192.168.100.50" end="192.168.100.100"/>
       </dhcp>
     </ip>
   </network>
   ```

2. Zaregistrujte a spusťte síť v `libvirt`:
   ```bash
   sudo virsh net-define malware-net.xml
   sudo virsh net-start malware-net
   sudo virsh net-autostart malware-net
   ```

3. Uzavřete rozhraní `virbr-mal` ve `firewalld` (výchozí politika `DROP`, povolen jen DHCP, DNS pro zachycení a port 8000 pro jednorázový přenos vzorku):
   ```bash
   sudo firewall-cmd --permanent --new-zone=malware-sandbox
   sudo firewall-cmd --permanent --zone=malware-sandbox --set-target=DROP
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-service=dhcp
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-service=dns
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-port=8000/tcp
   sudo firewall-cmd --permanent --zone=malware-sandbox --add-interface=virbr-mal
   sudo firewall-cmd --reload
   ```

4. **Kontrola:** ověřte, že most běží a má adresu `192.168.100.1/24`:
   ```bash
   ip a show virbr-mal
   sudo virsh net-list --all
   ```

---

## 2. Příprava virtuálního stroje (`Alpine_3.24_1`) a snímku `clean_base`

1. Ve `virt-manager` vytvořte nový VM:
   - **Název:** `Alpine_3.24_1`
   - **Parametry:** 1 vCPU, 512 MB RAM, 8 GB disk (`vda`)
   - **ISO:** `alpine-virt-3.24.x-x86_64.iso`
   - **Síť:** `Virtual network 'malware-net'`
2. Nastartujte VM z ISO, přihlaste se jako `root` (bez hesla) a spusťte instalaci:
   ```bash
   setup-alpine
   ```
   - *Poznámka:* Obraz `alpine-virt` potřebuje pro instalaci zavaděče `syslinux` na disk krátkodobý přístup k repozitáři. Před krokem zápisu na disk dočasně přepněte síťovou kartu VM na `default` (NAT), dokončete `setup-apkrepos -1` a `setup-disk -m sys /dev/vda`, poté VM vypněte (`poweroff`), přepněte NIC zpět na `malware-net` a síť `default` zastavte (`sudo virsh net-destroy default`).
3. Nastartujte VM už z disku, přihlaste se a povolte síť při startu:
   ```bash
   rc-update add networking default
   ip a
   ```
4. **Ověření izolace (povinný test před prací s malwarem):**
   ```bash
   ping -c 2 1.1.1.1
   ```
   *Příkaz **musí selhat** (`Network unreachable` nebo `100% packet loss`). Pokud odpovídá, nepokračujte a zkontrolujte síťovou kartu VM.*
5. Vypněte VM (`poweroff`) a na hostiteli vytvořte čistý referenční snímek:
   ```bash
   sudo virsh snapshot-create-as Alpine_3.24_1 clean_base "Clean isolated Alpine state"
   sudo virsh snapshot-list Alpine_3.24_1
   ```

---

## 3. Statická analýza vzorku (bez spuštění)

1. Vytvořte pracovní složku na hostiteli a stáhněte vzorek z **MalwareBazaar** (`bazaar.abuse.ch`) podle SHA-256:
   - **SHA-256:** `f599eb757c966e510f84b6901c78876b020262f9c7512290bb32c3662cef044c`
2. Rozbalte archiv (heslo `infected`), odeberte právo spuštění a ověřte hash i ELF hlavičky:
   ```bash
   mkdir -p ~/mirai_lab && cd ~/mirai_lab
   chmod 644 sample.elf
   sha256sum sample.elf
   file sample.elf
   readelf -h -S sample.elf
   strings -n 8 sample.elf | grep -i upx
   ```
   *Očekávaný výsledek:* `ELF 64-bit LSB executable, x86-64, statically linked, stripped`, Entry point `0x4021f0`, bez UPX komprese.

3. Otevřete `sample.elf` v **Ghidře** (`x86:LE:64:default:gcc`), spusťte výchozí *Auto Analyze* a postupujte podle adres (klávesa `G` = *Go To*):
   - **`0x4021f0` (`entry`):** sledujte volání `FUN_0040dfe0` (`__libc_start_main`). První argument v registru `RDI` je adresa uživatelské funkce `main` (`0x4018b0`).
   - **`0x4018b0` (`main`):** ověřte maskování procesu (`"kworker/0:1"`), práci s `/proc/self/exe` (samo-odstranění), otevření TCP soketu `socket(AF_INET, SOCK_STREAM, 0)` a volání `resolve_cnc_addr` + `connect`.
   - **`0x40b560` (`obfuscate`) a `0x4ef0f4` (`.data`):** z adresy `0x4ef0f4` vyčtěte 32bitový XOR klíč `0x6D53D2C2`. Protože funkce xoruje každý bajt postupně všemi 4 bajty klíče, efektivní klíč je jediný bajt:
     `0xC2 ^ 0xD2 ^ 0x53 ^ 0x6D = 0x2E`.
   - **`0x40ac40` (`resolve_cnc_addr`):** ověřte cyklus přes 4 C2 domény (`table_unlock_val` → DNS překlad → opětovné zamčení) a nastavení portu `0xb288` (v Big-Endian `0x88b2` = **TCP 34994**).

4. **Rychlé ověření XOR dešifrace na hostiteli (bez spuštění malwaru):**
   ```bash
   python3 -c 'data = bytes.fromhex("43 56 19 5d 5a 4f 5a 00 4a 5b 4d 45 4a 40 5d 00 41 5c 49"); print(bytes(b ^ 0x2E for b in data).decode())'
   # Výstup: mx7stat.duckdns.org
   ```

---

## 4. Dynamická analýza provozu ve Wiresharku

Protože vzorek obchází `/etc/resolv.conf` a posílá UDP DNS dotazy přímo na veřejné resolvery (`223.5.5.5`, `119.29.29.29`), nastavíme na hostiteli dočasné `DNAT` přesměrování na `192.168.100.1`:

```bash
sudo iptables -t nat -A PREROUTING -i virbr-mal -p udp --dport 53 -j DNAT --to-destination 192.168.100.1:53
```

1. Spusťte **Wireshark** na rozhraní `virbr-mal` a nastavte zobrazovací filtr:
   ```text
   dns or tcp.port == 34994 or tcp.port == 22
   ```
2. V terminálu na hostiteli (ve složce `~/mirai_lab`) spusťte dočasný HTTP server pro přenos vzorku do VM:
   ```bash
   python3 -m http.server 8000 --bind 192.168.100.1
   ```
3. Spusťte VM (`sudo virsh start Alpine_3.24_1`), přihlaste se přes konzoli ve `virt-manager` a proveďte test:
   ```bash
   ip route add default via 192.168.100.1
   wget http://192.168.100.1:8000/sample.elf -O /tmp/bot
   chmod +x /tmp/bot
   /tmp/bot
   ps aux
   ```
4. **Co sledovat:**
   - V `ps aux` se objeví procesy maskované jako `{kworker/0:1}` s nenulovou virtuální pamětí (`VSZ`) a smazaným souborem `/tmp/bot`.
   - Ve Wiresharku se objeví UDP DNS dotazy na všechny čtyři C2 domény (`mx7stat.duckdns.org`, `djii345fkkier.ccwu.cc`, `dfweiiidf.cc.cd`, `yougegpt.eu.org`) směřující na `223.5.5.5` a `119.29.29.29` (odpověď `Refused`), následované pokusem o záložní TCP spojení `[SYN]` na `115.11.111.11:22` (`[RST, ACK]`).
5. Zastavte HTTP server (`Ctrl+C`) a ve Wiresharku uložte záznam jako `mirai_c2_capture.pcap`.

---

## 5. Ověření detekčních pravidel Suricata NIDS nad `.pcap`

Uložte pravidla do souboru `local.rules`:
```text
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"MALWARE-CNC Linux.Mirai Variant Registration Handshake"; flow:established,to_server; dsize:13<>32; content:"|00 00 00 01 c9 93 fb a4 bf 08 42 b3|"; depth:12; classtype:trojan-activity; sid:20261201; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"MALWARE-CNC Mirai C2 Domain Query (djii345fkkier.ccwu.cc)"; dns.query; content:"djii345fkkier.ccwu.cc"; nocase; classtype:trojan-activity; sid:20261202; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"MALWARE-CNC Mirai C2 Domain Query (mx7stat.duckdns.org)"; dns.query; content:"mx7stat.duckdns.org"; nocase; classtype:trojan-activity; sid:20261203; rev:1;)
```

Spusťte Suricatu v offline režimu nad zachyceným souborem `.pcap` a zkontrolujte vygenerované alarmy:
```bash
mkdir -p ./suricata_out
suricata -r mirai_c2_capture.pcap -S local.rules -l ./suricata_out
cat ./suricata_out/fast.log
```
*V `fast.log` se zobrazí shody pro DNS pravidla (`sid:20261202`, `sid:20261203`). Pravidlo `sid:20261201` cílí na 19bajtový handshake po navázání TCP spojení se skutečným C2.*

---

## 6. Úklid a návrat do čistého stavu

Po dokončení analýzy vždy ukončete infikovaný VM, vraťte snapshot a odstraňte dočasné `DNAT` pravidlo:

```bash
sudo virsh destroy Alpine_3.24_1
sudo virsh snapshot-revert Alpine_3.24_1 clean_base
sudo iptables -t nat -D PREROUTING -i virbr-mal -p udp --dport 53 -j DNAT --to-destination 192.168.100.1:53
```

---

## 7. Časté problémy a řešení (Troubleshooting)

- **Wireshark nevidí rozhraní `virbr-mal`:** ověřte, že je uživatel ve skupině `wireshark` (`groups`), případně spusťte `sudo wireshark` nebo `sudo dumpcap -i virbr-mal -w mirai_c2_capture.pcap`.
- **Malware ve VM negeneruje žádný síťový provoz:** zkontrolujte, že jste ve VM nastavili výchozí bránu (`ip route add default via 192.168.100.1`), jinak jádro pakety pro `223.5.5.5` rovnou zahodí jako *Network unreachable*.
- **VM nedostal IP adresu z DHCP:** zkontrolujte `sudo virsh net-list --all` a pravidlo `--add-service=dhcp` v zóně `malware-sandbox`.
