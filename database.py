"""
Module de gestion de base de données SQLite pour l'IDPS
Stocke l'historique des paquets, attaques et IP bloquées
"""

import sqlite3
import os
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import json
import config
from logger import get_logger


class Database:
    """
    Gestionnaire de base de données pour l'IDPS
    """
    
    def __init__(self, db_file: str = config.DATABASE_FILE):
        """
        Initialise la connexion à la base de données
        
        Args:
            db_file: Chemin du fichier de base de données
        """
        self.db_file = db_file
        self.logger = get_logger()
        self.conn: Optional[sqlite3.Connection] = None
        
        # Créer la base de données et les tables
        self._create_database()
        
        self.logger.log_event('INFO', f'Base de données initialisée: {db_file}', 'SYSTEM', 'DB')
    
    def _create_database(self) -> None:
        """
        Crée la base de données et les tables si elles n'existent pas
        """
        try:
            self.conn = sqlite3.connect(self.db_file, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row  # Pour accéder aux colonnes par nom
            
            cursor = self.conn.cursor()
            
            # Table des paquets
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    packet_size INTEGER,
                    flags TEXT,
                    status TEXT DEFAULT 'Normal',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Table des attaques
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attacks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'WARNING',
                    details TEXT,
                    blocked BOOLEAN DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Table des IP bloquées
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    blocked_at TEXT NOT NULL,
                    unblocked_at TEXT,
                    duration INTEGER,
                    permanent BOOLEAN DEFAULT 0,
                    is_active BOOLEAN DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Index pour améliorer les performances
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_src_ip ON attacks(src_ip)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_blocked_ips_ip ON blocked_ips(ip_address)')
            
            self.conn.commit()
            
        except Exception as e:
            self.logger.log_error(e, 'lors de la création de la base de données')
    
    def insert_packet(self, packet_data: Dict[str, Any]) -> Optional[int]:
        """
        Insère un paquet dans la base de données
        
        Args:
            packet_data: Données du paquet
            
        Returns:
            int: ID du paquet inséré ou None si erreur
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                INSERT INTO packets (
                    timestamp, src_ip, dst_ip, src_port, dst_port,
                    protocol, packet_size, flags, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                packet_data.get('timestamp', datetime.now()).isoformat(),
                packet_data.get('src_ip', ''),
                packet_data.get('dst_ip', ''),
                packet_data.get('src_port'),
                packet_data.get('dst_port'),
                packet_data.get('protocol', ''),
                packet_data.get('packet_size', 0),
                packet_data.get('flags', ''),
                packet_data.get('status', 'Normal')
            ))
            
            self.conn.commit()
            return cursor.lastrowid
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'insertion d\'un paquet')
            return None
    
    def insert_attack(self, attack_data: Dict[str, Any]) -> Optional[int]:
        """
        Insère une attaque dans la base de données
        
        Args:
            attack_data: Données de l'attaque
            
        Returns:
            int: ID de l'attaque insérée ou None si erreur
        """
        try:
            cursor = self.conn.cursor()
            
            # Convertir les détails en JSON
            details_json = json.dumps(attack_data.get('details', {}))
            
            cursor.execute('''
                INSERT INTO attacks (
                    timestamp, src_ip, attack_type, severity, details, blocked
                ) VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                attack_data.get('timestamp', datetime.now()).isoformat(),
                attack_data.get('src_ip', ''),
                attack_data.get('attack_type', ''),
                attack_data.get('severity', 'WARNING'),
                details_json,
                attack_data.get('blocked', False)
            ))
            
            self.conn.commit()
            return cursor.lastrowid
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'insertion d\'une attaque')
            return None
    
    def insert_blocked_ip(
        self,
        ip_address: str,
        reason: str,
        duration: Optional[int] = None,
        permanent: bool = False
    ) -> Optional[int]:
        """
        Insère une IP bloquée dans la base de données
        
        Args:
            ip_address: Adresse IP
            reason: Raison du blocage
            duration: Durée en secondes
            permanent: Blocage permanent
            
        Returns:
            int: ID de l'entrée ou None si erreur
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (
                    ip_address, reason, blocked_at, duration, permanent, is_active
                ) VALUES (?, ?, ?, ?, ?, 1)
            ''', (
                ip_address,
                reason,
                datetime.now().isoformat(),
                duration,
                permanent
            ))
            
            self.conn.commit()
            return cursor.lastrowid
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'insertion d\'une IP bloquée')
            return None
    
    def unblock_ip(self, ip_address: str) -> bool:
        """
        Marque une IP comme débloquée
        
        Args:
            ip_address: Adresse IP
            
        Returns:
            bool: True si succès
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                UPDATE blocked_ips
                SET is_active = 0, unblocked_at = ?
                WHERE ip_address = ? AND is_active = 1
            ''', (datetime.now().isoformat(), ip_address))
            
            self.conn.commit()
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du déblocage d\'une IP')
            return False
    
    def query_attacks_by_ip(self, ip_address: str, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Récupère les attaques d'une IP spécifique
        
        Args:
            ip_address: Adresse IP
            limit: Nombre maximum de résultats
            
        Returns:
            list: Liste des attaques
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                SELECT * FROM attacks
                WHERE src_ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (ip_address, limit))
            
            rows = cursor.fetchall()
            
            attacks = []
            for row in rows:
                attack = dict(row)
                # Parser les détails JSON
                if attack['details']:
                    attack['details'] = json.loads(attack['details'])
                attacks.append(attack)
            
            return attacks
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la requête des attaques par IP')
            return []
    
    def query_recent_attacks(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Récupère les attaques récentes
        
        Args:
            limit: Nombre maximum de résultats
            
        Returns:
            list: Liste des attaques
        """
        try:
            cursor = self.conn.cursor()
            
            cursor.execute('''
                SELECT * FROM attacks
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            
            attacks = []
            for row in rows:
                attack = dict(row)
                if attack['details']:
                    attack['details'] = json.loads(attack['details'])
                attacks.append(attack)
            
            return attacks
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la requête des attaques récentes')
            return []
    
    def get_statistics(self, time_range: Optional[str] = None) -> Dict[str, Any]:
        """
        Récupère des statistiques
        
        Args:
            time_range: Plage de temps (ex: '1 day', '1 hour', '7 days')
            
        Returns:
            dict: Statistiques
        """
        try:
            cursor = self.conn.cursor()
            
            stats = {}
            
            # Clause WHERE pour le temps
            time_clause = ""
            if time_range:
                time_clause = f"WHERE timestamp >= datetime('now', '-{time_range}')"
            
            # Total de paquets
            cursor.execute(f'SELECT COUNT(*) FROM packets {time_clause}')
            stats['total_packets'] = cursor.fetchone()[0]
            
            # Total d'attaques
            cursor.execute(f'SELECT COUNT(*) FROM attacks {time_clause}')
            stats['total_attacks'] = cursor.fetchone()[0]
            
            # Attaques par type
            cursor.execute(f'''
                SELECT attack_type, COUNT(*) as count
                FROM attacks {time_clause}
                GROUP BY attack_type
                ORDER BY count DESC
            ''')
            stats['attacks_by_type'] = {row[0]: row[1] for row in cursor.fetchall()}
            
            # Top IP attaquantes
            cursor.execute(f'''
                SELECT src_ip, COUNT(*) as count
                FROM attacks {time_clause}
                GROUP BY src_ip
                ORDER BY count DESC
                LIMIT 10
            ''')
            stats['top_attackers'] = {row[0]: row[1] for row in cursor.fetchall()}
            
            # Paquets par protocole
            cursor.execute(f'''
                SELECT protocol, COUNT(*) as count
                FROM packets {time_clause}
                GROUP BY protocol
                ORDER BY count DESC
            ''')
            stats['packets_by_protocol'] = {row[0]: row[1] for row in cursor.fetchall()}
            
            # IP bloquées actives
            cursor.execute('SELECT COUNT(*) FROM blocked_ips WHERE is_active = 1')
            stats['active_blocks'] = cursor.fetchone()[0]
            
            # IP bloquées totales
            cursor.execute('SELECT COUNT(*) FROM blocked_ips')
            stats['total_blocks'] = cursor.fetchone()[0]
            
            return stats
        
        except Exception as e:
            self.logger.log_error(e, 'lors du calcul des statistiques')
            return {}
    
    def export_to_csv(self, table: str, output_file: str, limit: Optional[int] = None) -> bool:
        """
        Exporte une table vers un fichier CSV
        
        Args:
            table: Nom de la table (packets, attacks, blocked_ips)
            output_file: Fichier de sortie
            limit: Nombre maximum de lignes (optionnel)
            
        Returns:
            bool: True si succès
        """
        try:
            import csv
            
            cursor = self.conn.cursor()
            
            # Requête
            query = f'SELECT * FROM {table} ORDER BY id DESC'
            if limit:
                query += f' LIMIT {limit}'
            
            cursor.execute(query)
            rows = cursor.fetchall()
            
            if not rows:
                self.logger.log_event('WARNING', f'Aucune donnée à exporter pour {table}', 'SYSTEM', 'DB')
                return False
            
            # Écrire le CSV
            with open(output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # En-têtes
                writer.writerow([description[0] for description in cursor.description])
                
                # Données
                writer.writerows(rows)
            
            self.logger.log_event('INFO', f'Export CSV réussi: {output_file}', 'SYSTEM', 'DB')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'export CSV')
            return False
    
    def cleanup_old_data(self, days: int = 30) -> Tuple[int, int]:
        """
        Nettoie les données anciennes
        
        Args:
            days: Nombre de jours à conserver
            
        Returns:
            tuple: (nombre de paquets supprimés, nombre d'attaques supprimées)
        """
        try:
            cursor = self.conn.cursor()
            
            # Supprimer les vieux paquets
            cursor.execute('''
                DELETE FROM packets
                WHERE timestamp < datetime('now', '-' || ? || ' days')
            ''', (days,))
            packets_deleted = cursor.rowcount
            
            # Supprimer les vieilles attaques
            cursor.execute('''
                DELETE FROM attacks
                WHERE timestamp < datetime('now', '-' || ? || ' days')
            ''', (days,))
            attacks_deleted = cursor.rowcount
            
            self.conn.commit()
            
            self.logger.log_event(
                'INFO',
                f'Nettoyage: {packets_deleted} paquets, {attacks_deleted} attaques supprimés',
                'SYSTEM',
                'DB'
            )
            
            return packets_deleted, attacks_deleted
        
        except Exception as e:
            self.logger.log_error(e, 'lors du nettoyage des données')
            return 0, 0
    
    def close(self) -> None:
        """
        Ferme la connexion à la base de données
        """
        if self.conn:
            self.conn.close()
            self.logger.log_event('INFO', 'Connexion à la base de données fermée', 'SYSTEM', 'DB')


# Test du module
if __name__ == "__main__":
    print("=== Test du module Database ===\n")
    
    # Créer une base de test
    test_db = "test_idps.db"
    if os.path.exists(test_db):
        os.remove(test_db)
    
    db = Database(test_db)
    
    # Test 1: Insérer des paquets
    print("Test 1: Insertion de paquets")
    for i in range(5):
        packet = {
            'timestamp': datetime.now(),
            'src_ip': f'192.168.1.{100+i}',
            'dst_ip': '192.168.1.1',
            'src_port': 50000 + i,
            'dst_port': 80,
            'protocol': 'TCP',
            'packet_size': 1000 + i * 100,
            'flags': 'SYN',
            'status': 'Normal'
        }
        packet_id = db.insert_packet(packet)
        if packet_id:
            print(f"  ✓ Paquet {packet_id} inséré")
    
    # Test 2: Insérer des attaques
    print("\nTest 2: Insertion d'attaques")
    attacks = [
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.200',
            'attack_type': 'SYN_Flood',
            'severity': 'CRITICAL',
            'details': {'syn_count': 150},
            'blocked': True
        },
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.201',
            'attack_type': 'Port_Scan',
            'severity': 'WARNING',
            'details': {'ports': [22, 80, 443]},
            'blocked': False
        }
    ]
    
    for attack in attacks:
        attack_id = db.insert_attack(attack)
        if attack_id:
            print(f"  ✓ Attaque {attack_id} insérée ({attack['attack_type']})")
    
    # Test 3: Insérer des IP bloquées
    print("\nTest 3: Insertion d'IP bloquées")
    if db.insert_blocked_ip('192.168.1.200', 'SYN_Flood', duration=3600):
        print("  ✓ IP 192.168.1.200 bloquée")
    
    # Test 4: Requêtes
    print("\nTest 4: Requêtes")
    attacks_by_ip = db.query_attacks_by_ip('192.168.1.200')
    print(f"  Attaques de 192.168.1.200: {len(attacks_by_ip)}")
    
    recent_attacks = db.query_recent_attacks(limit=10)
    print(f"  Attaques récentes: {len(recent_attacks)}")
    
    # Test 5: Statistiques
    print("\nTest 5: Statistiques")
    stats = db.get_statistics()
    print(f"  Total paquets: {stats['total_packets']}")
    print(f"  Total attaques: {stats['total_attacks']}")
    print(f"  Attaques par type: {stats['attacks_by_type']}")
    print(f"  IP bloquées actives: {stats['active_blocks']}")
    
    # Test 6: Export CSV
    print("\nTest 6: Export CSV")
    if db.export_to_csv('attacks', 'test_attacks.csv'):
        print("  ✓ Export CSV réussi")
    
    # Fermer la base
    db.close()
    
    print("\n✓ Tests terminés")
    print(f"\nFichiers générés: {test_db}, test_attacks.csv")
