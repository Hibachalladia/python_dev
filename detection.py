"""
Moteur de détection d'intrusions basé sur des règles
Détecte les attaques courantes : SYN flood, port scan, ARP spoofing, UDP flood
"""

from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
import config
from logger import get_logger


class DetectionEngine:
    """
    Moteur de détection d'intrusions par analyse de patterns
    """
    
    def __init__(self):
        """
        Initialise le moteur de détection
        """
        self.logger = get_logger()
        
        # Historique des paquets par IP source
        # Structure: {ip: deque([(timestamp, packet_data), ...])}
        self.packet_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=config.PACKET_BUFFER_SIZE)
        )
        
        # Compteurs SYN par IP
        # Structure: {ip: [(timestamp, count), ...]}
        self.syn_counts: Dict[str, List[Tuple[datetime, int]]] = defaultdict(list)
        
        # Ports accédés par IP
        # Structure: {ip: {port: timestamp}}
        self.port_access: Dict[str, Dict[int, datetime]] = defaultdict(dict)
        
        # Cache ARP (MAC -> IP)
        # Structure: {mac: {ip: timestamp}}
        self.arp_cache: Dict[str, Dict[str, datetime]] = defaultdict(dict)
        
        # Compteurs UDP par IP
        # Structure: {ip: [(timestamp, count), ...]}
        self.udp_counts: Dict[str, List[Tuple[datetime, int]]] = defaultdict(list)
        
        # Statistiques de détection
        self.detection_stats = {
            'syn_flood': 0,
            'port_scan': 0,
            'arp_spoof': 0,
            'udp_flood': 0,
            'total_detections': 0,
        }
        
        self.logger.log_event('INFO', 'Moteur de détection initialisé', 'SYSTEM', 'INIT')
    
    def analyze_packet(self, packet_data: Dict[str, Any]) -> Optional[str]:
        """
        Analyse un paquet et détecte les attaques potentielles
        
        Args:
            packet_data: Données du paquet analysé
            
        Returns:
            str: Type d'attaque détectée ou None
        """
        try:
            src_ip = packet_data.get('src_ip')
            if not src_ip:
                return None
            
            # Ajouter à l'historique
            timestamp = packet_data.get('timestamp', datetime.now())
            self.packet_history[src_ip].append((timestamp, packet_data))
            
            # Nettoyer les anciennes entrées
            self._cleanup_old_data()
            
            # Détections selon le protocole
            protocol = packet_data.get('protocol', '')
            
            # Détection SYN Flood (TCP)
            if protocol == 'TCP' and packet_data.get('flags'):
                if 'SYN' in packet_data['flags'] and 'ACK' not in packet_data['flags']:
                    if self.detect_syn_flood(src_ip):
                        self.detection_stats['syn_flood'] += 1
                        self.detection_stats['total_detections'] += 1
                        return 'SYN_Flood'
            
            # Détection Port Scan (TCP/UDP)
            if protocol in ['TCP', 'UDP']:
                dst_port = packet_data.get('dst_port')
                if dst_port:
                    if self.detect_port_scan(src_ip, dst_port):
                        self.detection_stats['port_scan'] += 1
                        self.detection_stats['total_detections'] += 1
                        return 'Port_Scan'
            
            # Détection ARP Spoofing
            if protocol == 'ARP':
                if self.detect_arp_spoofing(packet_data):
                    self.detection_stats['arp_spoof'] += 1
                    self.detection_stats['total_detections'] += 1
                    return 'ARP_Spoof'
            
            # Détection UDP Flood
            if protocol == 'UDP':
                if self.detect_udp_flood(src_ip):
                    self.detection_stats['udp_flood'] += 1
                    self.detection_stats['total_detections'] += 1
                    return 'UDP_Flood'
            
            return None
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'analyse d\'un paquet', src_ip)
            return None
    
    def detect_syn_flood(self, ip_source: str) -> bool:
        """
        Détecte une attaque SYN Flood
        
        Args:
            ip_source: Adresse IP source
            
        Returns:
            bool: True si SYN flood détecté
        """
        try:
            now = datetime.now()
            time_window = timedelta(seconds=config.SYN_FLOOD_TIME_WINDOW)
            
            # Compter les paquets SYN dans la fenêtre de temps
            syn_count = 0
            cutoff_time = now - time_window
            
            for timestamp, packet_data in self.packet_history[ip_source]:
                if timestamp < cutoff_time:
                    continue
                
                if packet_data.get('protocol') == 'TCP':
                    flags = packet_data.get('flags', '')
                    if 'SYN' in flags and 'ACK' not in flags:
                        syn_count += 1
            
            # Vérifier le seuil
            if syn_count >= config.SYN_FLOOD_THRESHOLD:
                self.logger.log_attack(
                    ip_source,
                    'SYN_Flood',
                    'CRITICAL',
                    {'syn_count': syn_count, 'threshold': config.SYN_FLOOD_THRESHOLD}
                )
                return True
            
            return False
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la détection SYN flood', ip_source)
            return False
    
    def detect_port_scan(self, ip_source: str, port: int) -> bool:
        """
        Détecte une tentative de scan de ports
        
        Args:
            ip_source: Adresse IP source
            port: Port accédé
            
        Returns:
            bool: True si port scan détecté
        """
        try:
            now = datetime.now()
            time_window = timedelta(seconds=config.PORT_SCAN_TIME_WINDOW)
            
            # Enregistrer l'accès au port
            self.port_access[ip_source][port] = now
            
            # Nettoyer les anciens accès
            cutoff_time = now - time_window
            ports_to_remove = [
                p for p, t in self.port_access[ip_source].items()
                if t < cutoff_time
            ]
            for p in ports_to_remove:
                del self.port_access[ip_source][p]
            
            # Compter les ports uniques accédés
            unique_ports = len(self.port_access[ip_source])
            
            # Vérifier le seuil
            if unique_ports >= config.PORT_SCAN_THRESHOLD:
                self.logger.log_attack(
                    ip_source,
                    'Port_Scan',
                    'WARNING',
                    {
                        'unique_ports': unique_ports,
                        'threshold': config.PORT_SCAN_THRESHOLD,
                        'ports': list(self.port_access[ip_source].keys())[:20]  # Limiter l'affichage
                    }
                )
                return True
            
            return False
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la détection de port scan', ip_source)
            return False
    
    def detect_arp_spoofing(self, packet_data: Dict[str, Any]) -> bool:
        """
        Détecte une tentative d'ARP spoofing
        
        Args:
            packet_data: Données du paquet ARP
            
        Returns:
            bool: True si ARP spoofing détecté
        """
        try:
            src_mac = packet_data.get('src_mac')
            src_ip = packet_data.get('src_ip')
            
            if not src_mac or not src_ip:
                return False
            
            now = datetime.now()
            
            # Vérifier si cette MAC a déjà été vue avec une IP différente
            if src_mac in self.arp_cache:
                for cached_ip, timestamp in list(self.arp_cache[src_mac].items()):
                    # Nettoyer les entrées expirées
                    if (now - timestamp).total_seconds() > config.ARP_CACHE_TIMEOUT:
                        del self.arp_cache[src_mac][cached_ip]
                        continue
                    
                    # Vérifier l'incohérence MAC/IP
                    if cached_ip != src_ip:
                        self.logger.log_attack(
                            src_ip,
                            'ARP_Spoof',
                            'CRITICAL',
                            {
                                'mac': src_mac,
                                'current_ip': src_ip,
                                'cached_ip': cached_ip,
                                'message': f'MAC {src_mac} associée à plusieurs IP'
                            }
                        )
                        return True
            
            # Vérifier si cette IP a déjà été vue avec une MAC différente
            for mac, ip_dict in self.arp_cache.items():
                if src_ip in ip_dict and mac != src_mac:
                    timestamp = ip_dict[src_ip]
                    if (now - timestamp).total_seconds() <= config.ARP_CACHE_TIMEOUT:
                        self.logger.log_attack(
                            src_ip,
                            'ARP_Spoof',
                            'CRITICAL',
                            {
                                'current_mac': src_mac,
                                'cached_mac': mac,
                                'ip': src_ip,
                                'message': f'IP {src_ip} associée à plusieurs MAC'
                            }
                        )
                        return True
            
            # Mettre à jour le cache
            self.arp_cache[src_mac][src_ip] = now
            
            return False
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la détection ARP spoofing')
            return False
    
    def detect_udp_flood(self, ip_source: str) -> bool:
        """
        Détecte une attaque UDP Flood
        
        Args:
            ip_source: Adresse IP source
            
        Returns:
            bool: True si UDP flood détecté
        """
        try:
            now = datetime.now()
            time_window = timedelta(seconds=config.UDP_FLOOD_TIME_WINDOW)
            
            # Compter les paquets UDP dans la fenêtre de temps
            udp_count = 0
            cutoff_time = now - time_window
            
            for timestamp, packet_data in self.packet_history[ip_source]:
                if timestamp < cutoff_time:
                    continue
                
                if packet_data.get('protocol') in ['UDP', 'DNS']:
                    udp_count += 1
            
            # Vérifier le seuil
            if udp_count >= config.UDP_FLOOD_THRESHOLD:
                self.logger.log_attack(
                    ip_source,
                    'UDP_Flood',
                    'WARNING',
                    {'udp_count': udp_count, 'threshold': config.UDP_FLOOD_THRESHOLD}
                )
                return True
            
            return False
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la détection UDP flood', ip_source)
            return False
    
    def _cleanup_old_data(self) -> None:
        """
        Nettoie les données anciennes pour libérer de la mémoire
        """
        try:
            now = datetime.now()
            max_age = timedelta(minutes=10)  # Garder 10 minutes d'historique
            
            # Nettoyer l'historique de paquets
            for ip in list(self.packet_history.keys()):
                # Filtrer les paquets récents
                recent_packets = deque(
                    [(ts, data) for ts, data in self.packet_history[ip]
                     if (now - ts) <= max_age],
                    maxlen=config.PACKET_BUFFER_SIZE
                )
                
                if recent_packets:
                    self.packet_history[ip] = recent_packets
                else:
                    del self.packet_history[ip]
            
            # Nettoyer le cache ARP
            for mac in list(self.arp_cache.keys()):
                for ip in list(self.arp_cache[mac].keys()):
                    if (now - self.arp_cache[mac][ip]).total_seconds() > config.ARP_CACHE_TIMEOUT:
                        del self.arp_cache[mac][ip]
                
                if not self.arp_cache[mac]:
                    del self.arp_cache[mac]
        
        except Exception as e:
            self.logger.log_error(e, 'lors du nettoyage des données')
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Récupère les statistiques de détection
        
        Returns:
            dict: Statistiques
        """
        return {
            **self.detection_stats,
            'tracked_ips': len(self.packet_history),
            'arp_cache_size': sum(len(ips) for ips in self.arp_cache.values()),
        }
    
    def reset_statistics(self) -> None:
        """
        Réinitialise les statistiques
        """
        self.detection_stats = {
            'syn_flood': 0,
            'port_scan': 0,
            'arp_spoof': 0,
            'udp_flood': 0,
            'total_detections': 0,
        }
        
        self.logger.log_event('INFO', 'Statistiques de détection réinitialisées', 'SYSTEM', 'DETECT')
    
    def get_suspicious_ips(self, threshold: int = 3) -> List[Tuple[str, int]]:
        """
        Récupère les IP les plus suspectes
        
        Args:
            threshold: Nombre minimum de paquets pour être considéré suspect
            
        Returns:
            list: Liste de tuples (ip, nombre_de_paquets) triée par nombre décroissant
        """
        suspicious = []
        
        for ip, packets in self.packet_history.items():
            if len(packets) >= threshold:
                suspicious.append((ip, len(packets)))
        
        # Trier par nombre de paquets décroissant
        suspicious.sort(key=lambda x: x[1], reverse=True)
        
        return suspicious


# Test du module
if __name__ == "__main__":
    import time
    
    print("=== Test du module DetectionEngine ===\n")
    
    detector = DetectionEngine()
    
    # Test 1: SYN Flood
    print("Test 1: Simulation SYN Flood")
    for i in range(config.SYN_FLOOD_THRESHOLD + 10):
        packet = {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'protocol': 'TCP',
            'flags': 'SYN',
            'src_port': 50000 + i,
            'dst_port': 80,
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"  ✓ {result} détecté après {i+1} paquets")
            break
    
    # Test 2: Port Scan
    print("\nTest 2: Simulation Port Scan")
    for port in range(1, config.PORT_SCAN_THRESHOLD + 5):
        packet = {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.200',
            'dst_ip': '192.168.1.1',
            'protocol': 'TCP',
            'flags': 'SYN',
            'src_port': 50000,
            'dst_port': port,
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"  ✓ {result} détecté après {port} ports")
            break
    
    # Test 3: ARP Spoofing
    print("\nTest 3: Simulation ARP Spoofing")
    # Premier paquet ARP normal
    packet1 = {
        'timestamp': datetime.now(),
        'src_ip': '192.168.1.50',
        'dst_ip': '192.168.1.1',
        'protocol': 'ARP',
        'src_mac': 'aa:bb:cc:dd:ee:ff',
        'dst_mac': 'ff:ff:ff:ff:ff:ff',
    }
    detector.analyze_packet(packet1)
    
    # Deuxième paquet avec même IP mais MAC différente
    packet2 = {
        'timestamp': datetime.now(),
        'src_ip': '192.168.1.50',
        'dst_ip': '192.168.1.1',
        'protocol': 'ARP',
        'src_mac': '11:22:33:44:55:66',
        'dst_mac': 'ff:ff:ff:ff:ff:ff',
    }
    result = detector.analyze_packet(packet2)
    if result:
        print(f"  ✓ {result} détecté")
    
    # Test 4: UDP Flood
    print("\nTest 4: Simulation UDP Flood")
    for i in range(config.UDP_FLOOD_THRESHOLD + 10):
        packet = {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.150',
            'dst_ip': '192.168.1.1',
            'protocol': 'UDP',
            'src_port': 50000 + i,
            'dst_port': 53,
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"  ✓ {result} détecté après {i+1} paquets")
            break
    
    # Afficher les statistiques
    print("\nStatistiques de détection:")
    stats = detector.get_statistics()
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # Afficher les IP suspectes
    print("\nIP suspectes:")
    for ip, count in detector.get_suspicious_ips():
        print(f"  {ip}: {count} paquets")
    
    print("\n✓ Tests terminés")
