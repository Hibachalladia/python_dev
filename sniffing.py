"""
Module de capture et d'analyse de paquets réseau
Utilise Scapy pour capturer le trafic en temps réel
"""

from scapy.all import sniff, IP, TCP, UDP, ARP, DNS, DNSQR, Raw
from scapy.packet import Packet
import threading
from typing import Callable, Optional, Dict, Any, List
from datetime import datetime
import config
from logger import get_logger


class PacketSniffer:
    """
    Classe de capture et d'analyse de paquets réseau
    """
    
    def __init__(self, interface: Optional[str] = None, callback: Optional[Callable] = None):
        """
        Initialise le sniffer de paquets
        
        Args:
            interface: Interface réseau à surveiller (None = toutes)
            callback: Fonction de callback appelée pour chaque paquet analysé
        """
        self.interface = interface or config.NETWORK_INTERFACE
        self.callback = callback
        self.running = False
        self.sniffer_thread: Optional[threading.Thread] = None
        self.packet_count = 0
        self.logger = get_logger()
        
        # Statistiques
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'arp_packets': 0,
            'dns_packets': 0,
            'other_packets': 0,
        }
        
        self.logger.log_event(
            'INFO',
            f'PacketSniffer initialisé (interface: {self.interface or "toutes"})',
            'SYSTEM',
            'INIT'
        )
    
    def start_sniffing(self) -> bool:
        """
        Démarre la capture de paquets dans un thread séparé
        
        Returns:
            bool: True si démarré avec succès, False sinon
        """
        if self.running:
            self.logger.log_event('WARNING', 'Sniffer déjà en cours', 'SYSTEM', 'SNIFF')
            return False
        
        try:
            self.running = True
            self.sniffer_thread = threading.Thread(
                target=self._sniff_loop,
                daemon=True,
                name="PacketSnifferThread"
            )
            self.sniffer_thread.start()
            
            self.logger.log_event('INFO', 'Capture de paquets démarrée', 'SYSTEM', 'SNIFF')
            return True
            
        except Exception as e:
            self.running = False
            self.logger.log_error(e, 'lors du démarrage du sniffer')
            return False
    
    def stop_sniffing(self) -> bool:
        """
        Arrête la capture de paquets proprement
        
        Returns:
            bool: True si arrêté avec succès, False sinon
        """
        if not self.running:
            self.logger.log_event('WARNING', 'Sniffer déjà arrêté', 'SYSTEM', 'SNIFF')
            return False
        
        try:
            self.running = False
            
            # Attendre la fin du thread (timeout de 5 secondes)
            if self.sniffer_thread and self.sniffer_thread.is_alive():
                self.sniffer_thread.join(timeout=5)
            
            self.logger.log_event(
                'INFO',
                f'Capture arrêtée ({self.packet_count} paquets capturés)',
                'SYSTEM',
                'SNIFF'
            )
            return True
            
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'arrêt du sniffer')
            return False
    
    def _sniff_loop(self) -> None:
        """
        Boucle principale de capture (exécutée dans un thread)
        """
        try:
            # Filtre pour capturer uniquement les paquets intéressants
            # tcp or udp or arp
            filter_str = "tcp or udp or arp"
            
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,  # Ne pas stocker les paquets en mémoire
                stop_filter=lambda x: not self.running,
                filter=filter_str
            )
            
        except PermissionError:
            self.logger.log_event(
                'ERROR',
                'Privilèges insuffisants pour capturer les paquets (exécutez en tant qu\'administrateur)',
                'SYSTEM',
                'SNIFF'
            )
            self.running = False
            
        except Exception as e:
            self.logger.log_error(e, 'dans la boucle de capture')
            self.running = False
    
    def _process_packet(self, packet: Packet) -> None:
        """
        Traite un paquet capturé
        
        Args:
            packet: Paquet Scapy capturé
        """
        try:
            self.packet_count += 1
            self.stats['total_packets'] += 1
            
            # Parser le paquet
            packet_data = self.parse_packet(packet)
            
            if packet_data:
                # Extraire les features
                features = self.extract_features(packet)
                packet_data['features'] = features
                
                # Logger le paquet en mode debug
                if config.DEBUG_MODE:
                    self.logger.log_packet(
                        packet_data.get('src_ip', 'N/A'),
                        packet_data.get('dst_ip', 'N/A'),
                        packet_data.get('protocol', 'N/A'),
                        packet_data.get('src_port'),
                        packet_data.get('dst_port'),
                        packet_data.get('flags')
                    )
                
                # Appeler le callback si défini
                if self.callback:
                    self.callback(packet_data)
        
        except Exception as e:
            self.logger.log_error(e, 'lors du traitement d\'un paquet')
    
    def parse_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Analyse détaillée d'un paquet
        
        Args:
            packet: Paquet Scapy
            
        Returns:
            dict: Informations du paquet ou None si non analysable
        """
        packet_data = {
            'timestamp': datetime.now(),
            'raw_packet': packet,
        }
        
        try:
            # Paquet IP
            if IP in packet:
                packet_data['src_ip'] = packet[IP].src
                packet_data['dst_ip'] = packet[IP].dst
                packet_data['ip_len'] = packet[IP].len
                packet_data['ttl'] = packet[IP].ttl
                
                # Paquet TCP
                if TCP in packet:
                    self.stats['tcp_packets'] += 1
                    packet_data['protocol'] = 'TCP'
                    packet_data['src_port'] = packet[TCP].sport
                    packet_data['dst_port'] = packet[TCP].dport
                    packet_data['flags'] = self._get_tcp_flags(packet[TCP])
                    packet_data['seq'] = packet[TCP].seq
                    packet_data['ack'] = packet[TCP].ack
                    packet_data['window'] = packet[TCP].window
                    
                    # Taille du payload
                    if Raw in packet:
                        packet_data['payload_size'] = len(packet[Raw].load)
                    else:
                        packet_data['payload_size'] = 0
                
                # Paquet UDP
                elif UDP in packet:
                    self.stats['udp_packets'] += 1
                    packet_data['protocol'] = 'UDP'
                    packet_data['src_port'] = packet[UDP].sport
                    packet_data['dst_port'] = packet[UDP].dport
                    packet_data['udp_len'] = packet[UDP].len
                    
                    # Vérifier si c'est du DNS
                    if DNS in packet and DNSQR in packet:
                        self.stats['dns_packets'] += 1
                        packet_data['dns_query'] = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                        packet_data['protocol'] = 'DNS'
                    
                    # Taille du payload
                    if Raw in packet:
                        packet_data['payload_size'] = len(packet[Raw].load)
                    else:
                        packet_data['payload_size'] = 0
                
                else:
                    self.stats['other_packets'] += 1
                    packet_data['protocol'] = 'IP_OTHER'
            
            # Paquet ARP
            elif ARP in packet:
                self.stats['arp_packets'] += 1
                packet_data['protocol'] = 'ARP'
                packet_data['src_ip'] = packet[ARP].psrc
                packet_data['dst_ip'] = packet[ARP].pdst
                packet_data['src_mac'] = packet[ARP].hwsrc
                packet_data['dst_mac'] = packet[ARP].hwdst
                packet_data['arp_op'] = packet[ARP].op  # 1=request, 2=reply
            
            else:
                self.stats['other_packets'] += 1
                packet_data['protocol'] = 'OTHER'
                return None  # Ignorer les paquets non IP/ARP
            
            # Taille totale du paquet
            packet_data['packet_size'] = len(packet)
            
            return packet_data
        
        except Exception as e:
            self.logger.log_error(e, 'lors du parsing d\'un paquet')
            return None
    
    def extract_features(self, packet: Packet) -> Dict[str, Any]:
        """
        Extrait les caractéristiques d'un paquet pour l'analyse ML
        
        Args:
            packet: Paquet Scapy
            
        Returns:
            dict: Features extraites
        """
        features = {
            'timestamp': datetime.now().timestamp(),
            'packet_size': len(packet),
            'protocol_tcp': 0,
            'protocol_udp': 0,
            'protocol_arp': 0,
            'has_syn': 0,
            'has_ack': 0,
            'has_fin': 0,
            'has_rst': 0,
            'has_psh': 0,
            'src_port': 0,
            'dst_port': 0,
        }
        
        try:
            if IP in packet:
                features['src_ip'] = packet[IP].src
                features['dst_ip'] = packet[IP].dst
                
                if TCP in packet:
                    features['protocol_tcp'] = 1
                    features['src_port'] = packet[TCP].sport
                    features['dst_port'] = packet[TCP].dport
                    
                    # Flags TCP
                    flags = packet[TCP].flags
                    features['has_syn'] = 1 if flags & 0x02 else 0  # SYN
                    features['has_ack'] = 1 if flags & 0x10 else 0  # ACK
                    features['has_fin'] = 1 if flags & 0x01 else 0  # FIN
                    features['has_rst'] = 1 if flags & 0x04 else 0  # RST
                    features['has_psh'] = 1 if flags & 0x08 else 0  # PSH
                
                elif UDP in packet:
                    features['protocol_udp'] = 1
                    features['src_port'] = packet[UDP].sport
                    features['dst_port'] = packet[UDP].dport
            
            elif ARP in packet:
                features['protocol_arp'] = 1
                features['src_ip'] = packet[ARP].psrc
                features['dst_ip'] = packet[ARP].pdst
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'extraction de features')
        
        return features
    
    def _get_tcp_flags(self, tcp_layer) -> str:
        """
        Convertit les flags TCP en chaîne lisible
        
        Args:
            tcp_layer: Couche TCP du paquet
            
        Returns:
            str: Flags sous forme de chaîne (ex: "SYN,ACK")
        """
        flags = []
        
        if tcp_layer.flags & 0x01:  # FIN
            flags.append('FIN')
        if tcp_layer.flags & 0x02:  # SYN
            flags.append('SYN')
        if tcp_layer.flags & 0x04:  # RST
            flags.append('RST')
        if tcp_layer.flags & 0x08:  # PSH
            flags.append('PSH')
        if tcp_layer.flags & 0x10:  # ACK
            flags.append('ACK')
        if tcp_layer.flags & 0x20:  # URG
            flags.append('URG')
        
        return ','.join(flags) if flags else 'NONE'
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Récupère les statistiques de capture
        
        Returns:
            dict: Statistiques
        """
        return {
            **self.stats,
            'is_running': self.running,
            'interface': self.interface,
        }
    
    def reset_statistics(self) -> None:
        """
        Réinitialise les statistiques
        """
        self.packet_count = 0
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'arp_packets': 0,
            'dns_packets': 0,
            'other_packets': 0,
        }
        
        self.logger.log_event('INFO', 'Statistiques réinitialisées', 'SYSTEM', 'SNIFF')


# Test du module
if __name__ == "__main__":
    import time
    
    print("=== Test du module PacketSniffer ===\n")
    print("ATTENTION: Ce test nécessite des privilèges administrateur\n")
    
    # Callback de test
    def test_callback(packet_data):
        protocol = packet_data.get('protocol', 'N/A')
        src_ip = packet_data.get('src_ip', 'N/A')
        dst_ip = packet_data.get('dst_ip', 'N/A')
        print(f"[{protocol}] {src_ip} -> {dst_ip}")
    
    # Créer le sniffer
    sniffer = PacketSniffer(callback=test_callback)
    
    # Démarrer la capture
    print("Démarrage de la capture (10 secondes)...\n")
    if sniffer.start_sniffing():
        time.sleep(10)
        
        # Arrêter la capture
        print("\nArrêt de la capture...")
        sniffer.stop_sniffing()
        
        # Afficher les statistiques
        stats = sniffer.get_statistics()
        print(f"\nStatistiques:")
        print(f"  Total: {stats['total_packets']}")
        print(f"  TCP: {stats['tcp_packets']}")
        print(f"  UDP: {stats['udp_packets']}")
        print(f"  ARP: {stats['arp_packets']}")
        print(f"  DNS: {stats['dns_packets']}")
        print(f"  Autres: {stats['other_packets']}")
    else:
        print("Erreur: impossible de démarrer la capture")
        print("Assurez-vous d'exécuter ce script en tant qu'administrateur")
    
    print("\n✓ Test terminé")
