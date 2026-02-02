"""
Système de prévention d'intrusions
Gère le blocage/déblocage d'IP via le firewall système
"""

import json
import os
import subprocess
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import config
from logger import get_logger


class PreventionSystem:
    """
    Système de blocage d'IP malveillantes
    """
    
    def __init__(self):
        """
        Initialise le système de prévention
        """
        self.logger = get_logger()
        self.blacklist: Dict[str, Dict[str, Any]] = {}
        self.blacklist_file = config.BLACKLIST_FILE
        self.auto_unblock_thread: Optional[threading.Thread] = None
        self.running = False
        
        # Charger la blacklist existante
        self.load_blacklist()
        
        # Vérifier les privilèges
        self._check_privileges()
        
        self.logger.log_event('INFO', 'Système de prévention initialisé', 'SYSTEM', 'PREVENT')
    
    def _check_privileges(self) -> bool:
        """
        Vérifie si le programme a les privilèges nécessaires
        
        Returns:
            bool: True si privilèges suffisants
        """
        if not config.ENABLE_AUTO_BLOCK:
            return True
        
        try:
            if config.OS_TYPE == "Windows":
                # Tester une commande firewall simple
                result = subprocess.run(
                    ['netsh', 'advfirewall', 'show', 'allprofiles'],
                    capture_output=True,
                    timeout=5
                )
                if result.returncode != 0:
                    self.logger.log_event(
                        'WARNING',
                        'Privilèges insuffisants - Exécutez en tant qu\'administrateur',
                        'SYSTEM',
                        'PREVENT'
                    )
                    return False
            
            elif config.OS_TYPE == "Linux":
                # Tester iptables
                result = subprocess.run(
                    ['iptables', '-L', '-n'],
                    capture_output=True,
                    timeout=5
                )
                if result.returncode != 0:
                    self.logger.log_event(
                        'WARNING',
                        'Privilèges insuffisants - Exécutez avec sudo',
                        'SYSTEM',
                        'PREVENT'
                    )
                    return False
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la vérification des privilèges')
            return False
    
    def block_ip(
        self,
        ip_address: str,
        reason: str,
        duration: Optional[int] = None,
        permanent: bool = False
    ) -> bool:
        """
        Bloque une adresse IP
        
        Args:
            ip_address: Adresse IP à bloquer
            reason: Raison du blocage
            duration: Durée du blocage en secondes (None = utiliser config)
            permanent: Si True, blocage permanent
            
        Returns:
            bool: True si blocage réussi
        """
        # Vérifier la whitelist
        if ip_address in config.IP_WHITELIST:
            self.logger.log_event(
                'WARNING',
                f'IP dans la whitelist, blocage ignoré: {reason}',
                ip_address,
                'WHITELIST'
            )
            return False
        
        # Vérifier si déjà bloquée
        if self.is_blocked(ip_address):
            self.logger.log_event(
                'INFO',
                'IP déjà bloquée',
                ip_address,
                reason
            )
            return True
        
        try:
            # Déterminer si blocage permanent
            if not permanent:
                permanent = reason in config.PERMANENT_BLOCK_ATTACKS
            
            # Déterminer la durée
            if duration is None and not permanent:
                duration = config.DEFAULT_BLOCK_DURATION
            
            # Bloquer via le firewall
            if config.ENABLE_AUTO_BLOCK:
                if not self._firewall_block(ip_address):
                    return False
            
            # Ajouter à la blacklist
            self.blacklist[ip_address] = {
                'reason': reason,
                'blocked_at': datetime.now().isoformat(),
                'duration': duration,
                'permanent': permanent,
            }
            
            # Sauvegarder
            self.save_blacklist()
            
            # Logger
            self.logger.log_blocked_ip(ip_address, reason, duration, permanent)
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du blocage d\'IP', ip_address)
            return False
    
    def unblock_ip(self, ip_address: str) -> bool:
        """
        Débloque une adresse IP
        
        Args:
            ip_address: Adresse IP à débloquer
            
        Returns:
            bool: True si déblocage réussi
        """
        if not self.is_blocked(ip_address):
            self.logger.log_event('WARNING', 'IP non bloquée', ip_address, 'UNBLOCK')
            return False
        
        try:
            # Débloquer via le firewall
            if config.ENABLE_AUTO_BLOCK:
                if not self._firewall_unblock(ip_address):
                    return False
            
            # Retirer de la blacklist
            reason = self.blacklist[ip_address]['reason']
            del self.blacklist[ip_address]
            
            # Sauvegarder
            self.save_blacklist()
            
            # Logger
            self.logger.log_unblocked_ip(ip_address, 'Manuel')
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du déblocage d\'IP', ip_address)
            return False
    
    def _firewall_block(self, ip_address: str) -> bool:
        """
        Bloque une IP via le firewall système
        
        Args:
            ip_address: Adresse IP
            
        Returns:
            bool: True si succès
        """
        if not config.FIREWALL_BLOCK_CMD:
            self.logger.log_event(
                'WARNING',
                f'Commande firewall non configurée pour {config.OS_TYPE}',
                'SYSTEM',
                'FIREWALL'
            )
            return False
        
        try:
            cmd = config.FIREWALL_BLOCK_CMD.format(ip=ip_address)
            
            if config.OS_TYPE == "Windows":
                # Windows: utiliser shell=True pour netsh
                result = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True,
                    timeout=10,
                    text=True
                )
            else:
                # Linux: split la commande
                result = subprocess.run(
                    cmd.split(),
                    capture_output=True,
                    timeout=10,
                    text=True
                )
            
            if result.returncode == 0:
                self.logger.log_event(
                    'INFO',
                    'IP bloquée via firewall',
                    ip_address,
                    'FIREWALL'
                )
                return True
            else:
                self.logger.log_event(
                    'ERROR',
                    f'Erreur firewall: {result.stderr}',
                    ip_address,
                    'FIREWALL'
                )
                return False
        
        except subprocess.TimeoutExpired:
            self.logger.log_event(
                'ERROR',
                'Timeout lors du blocage firewall',
                ip_address,
                'FIREWALL'
            )
            return False
        
        except Exception as e:
            self.logger.log_error(e, 'lors du blocage firewall', ip_address)
            return False
    
    def _firewall_unblock(self, ip_address: str) -> bool:
        """
        Débloque une IP via le firewall système
        
        Args:
            ip_address: Adresse IP
            
        Returns:
            bool: True si succès
        """
        if not config.FIREWALL_UNBLOCK_CMD:
            return False
        
        try:
            cmd = config.FIREWALL_UNBLOCK_CMD.format(ip=ip_address)
            
            if config.OS_TYPE == "Windows":
                result = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True,
                    timeout=10,
                    text=True
                )
            else:
                result = subprocess.run(
                    cmd.split(),
                    capture_output=True,
                    timeout=10,
                    text=True
                )
            
            if result.returncode == 0:
                self.logger.log_event(
                    'INFO',
                    'IP débloquée via firewall',
                    ip_address,
                    'FIREWALL'
                )
                return True
            else:
                # Sur Linux, la commande peut échouer si la règle n'existe pas
                # Ce n'est pas forcément une erreur
                if config.OS_TYPE == "Linux" and "Bad rule" in result.stderr:
                    return True
                
                self.logger.log_event(
                    'WARNING',
                    f'Erreur firewall: {result.stderr}',
                    ip_address,
                    'FIREWALL'
                )
                return True  # Continuer quand même
        
        except Exception as e:
            self.logger.log_error(e, 'lors du déblocage firewall', ip_address)
            return False
    
    def is_blocked(self, ip_address: str) -> bool:
        """
        Vérifie si une IP est bloquée
        
        Args:
            ip_address: Adresse IP
            
        Returns:
            bool: True si bloquée
        """
        return ip_address in self.blacklist
    
    def load_blacklist(self) -> bool:
        """
        Charge la blacklist depuis le fichier
        
        Returns:
            bool: True si succès
        """
        if not os.path.exists(self.blacklist_file):
            self.logger.log_event('INFO', 'Aucune blacklist existante', 'SYSTEM', 'BLACKLIST')
            return True
        
        try:
            with open(self.blacklist_file, 'r', encoding='utf-8') as f:
                self.blacklist = json.load(f)
            
            self.logger.log_event(
                'INFO',
                f'Blacklist chargée ({len(self.blacklist)} IP)',
                'SYSTEM',
                'BLACKLIST'
            )
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du chargement de la blacklist')
            return False
    
    def save_blacklist(self) -> bool:
        """
        Sauvegarde la blacklist dans le fichier
        
        Returns:
            bool: True si succès
        """
        try:
            with open(self.blacklist_file, 'w', encoding='utf-8') as f:
                json.dump(self.blacklist, f, indent=2, ensure_ascii=False)
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la sauvegarde de la blacklist')
            return False
    
    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """
        Récupère la liste des IP bloquées
        
        Returns:
            list: Liste des IP avec leurs informations
        """
        blocked_list = []
        
        for ip, info in self.blacklist.items():
            blocked_list.append({
                'ip': ip,
                **info
            })
        
        # Trier par date de blocage (plus récent en premier)
        blocked_list.sort(
            key=lambda x: x['blocked_at'],
            reverse=True
        )
        
        return blocked_list
    
    def start_auto_unblock(self) -> bool:
        """
        Démarre le thread de déblocage automatique
        
        Returns:
            bool: True si démarré
        """
        if self.running:
            return False
        
        try:
            self.running = True
            self.auto_unblock_thread = threading.Thread(
                target=self._auto_unblock_loop,
                daemon=True,
                name="AutoUnblockThread"
            )
            self.auto_unblock_thread.start()
            
            self.logger.log_event('INFO', 'Auto-unblock démarré', 'SYSTEM', 'PREVENT')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du démarrage auto-unblock')
            self.running = False
            return False
    
    def stop_auto_unblock(self) -> bool:
        """
        Arrête le thread de déblocage automatique
        
        Returns:
            bool: True si arrêté
        """
        if not self.running:
            return False
        
        try:
            self.running = False
            
            if self.auto_unblock_thread and self.auto_unblock_thread.is_alive():
                self.auto_unblock_thread.join(timeout=5)
            
            self.logger.log_event('INFO', 'Auto-unblock arrêté', 'SYSTEM', 'PREVENT')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'arrêt auto-unblock')
            return False
    
    def _auto_unblock_loop(self) -> None:
        """
        Boucle de déblocage automatique (exécutée dans un thread)
        """
        while self.running:
            try:
                self.auto_unblock_expired()
                time.sleep(config.AUTO_UNBLOCK_CHECK_INTERVAL)
            
            except Exception as e:
                self.logger.log_error(e, 'dans la boucle auto-unblock')
    
    def auto_unblock_expired(self) -> int:
        """
        Débloque les IP dont la durée a expiré
        
        Returns:
            int: Nombre d'IP débloquées
        """
        unblocked_count = 0
        now = datetime.now()
        
        # Liste des IP à débloquer
        to_unblock = []
        
        for ip, info in self.blacklist.items():
            # Ignorer les blocages permanents
            if info.get('permanent', False):
                continue
            
            # Vérifier l'expiration
            blocked_at = datetime.fromisoformat(info['blocked_at'])
            duration = info.get('duration')
            
            if duration is not None:
                expiration = blocked_at + timedelta(seconds=duration)
                
                if now >= expiration:
                    to_unblock.append(ip)
        
        # Débloquer les IP expirées
        for ip in to_unblock:
            if self.unblock_ip(ip):
                unblocked_count += 1
                self.logger.log_unblocked_ip(ip, 'Expiration')
        
        return unblocked_count
    
    def clear_blacklist(self) -> bool:
        """
        Efface toute la blacklist
        
        Returns:
            bool: True si succès
        """
        try:
            # Débloquer toutes les IP
            for ip in list(self.blacklist.keys()):
                self.unblock_ip(ip)
            
            self.blacklist = {}
            self.save_blacklist()
            
            self.logger.log_event('INFO', 'Blacklist effacée', 'SYSTEM', 'BLACKLIST')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'effacement de la blacklist')
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Récupère les statistiques de blocage
        
        Returns:
            dict: Statistiques
        """
        stats = {
            'total_blocked': len(self.blacklist),
            'permanent_blocks': 0,
            'temporary_blocks': 0,
            'blocks_by_reason': {},
        }
        
        for ip, info in self.blacklist.items():
            if info.get('permanent', False):
                stats['permanent_blocks'] += 1
            else:
                stats['temporary_blocks'] += 1
            
            reason = info.get('reason', 'Unknown')
            stats['blocks_by_reason'][reason] = \
                stats['blocks_by_reason'].get(reason, 0) + 1
        
        return stats


# Test du module
if __name__ == "__main__":
    print("=== Test du module PreventionSystem ===\n")
    print("ATTENTION: Ce test nécessite des privilèges administrateur\n")
    
    prevention = PreventionSystem()
    
    # Test 1: Bloquer une IP
    print("Test 1: Blocage d'IP")
    test_ip = "192.168.99.99"  # IP de test
    if prevention.block_ip(test_ip, "SYN_Flood", duration=60):
        print(f"  ✓ IP {test_ip} bloquée")
    
    # Test 2: Vérifier si bloquée
    print("\nTest 2: Vérification de blocage")
    if prevention.is_blocked(test_ip):
        print(f"  ✓ IP {test_ip} est bien bloquée")
    
    # Test 3: Liste des IP bloquées
    print("\nTest 3: Liste des IP bloquées")
    blocked = prevention.get_blocked_ips()
    for entry in blocked:
        print(f"  • {entry['ip']}: {entry['reason']} (permanent: {entry['permanent']})")
    
    # Test 4: Statistiques
    print("\nTest 4: Statistiques")
    stats = prevention.get_statistics()
    print(f"  Total bloquées: {stats['total_blocked']}")
    print(f"  Permanentes: {stats['permanent_blocks']}")
    print(f"  Temporaires: {stats['temporary_blocks']}")
    print(f"  Par raison: {stats['blocks_by_reason']}")
    
    # Test 5: Débloquer
    print("\nTest 5: Déblocage d'IP")
    if prevention.unblock_ip(test_ip):
        print(f"  ✓ IP {test_ip} débloquée")
    
    # Test 6: Vérifier après déblocage
    print("\nTest 6: Vérification après déblocage")
    if not prevention.is_blocked(test_ip):
        print(f"  ✓ IP {test_ip} n'est plus bloquée")
    
    print("\n✓ Tests terminés")
    print("\nNOTE: Si vous voyez des erreurs de privilèges, exécutez ce script")
    print("      en tant qu'administrateur (Windows) ou avec sudo (Linux)")
