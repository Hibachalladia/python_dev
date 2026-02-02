"""
Point d'entrée principal du système IDPS
Orchestre tous les composants: sniffing, détection, ML, prévention, GUI
"""

import threading
import time
import sys
import os
from datetime import datetime
from typing import Optional, Dict, Any

# Importer tous les modules
import config
from logger import get_logger, Logger
from sniffing import PacketSniffer
from detection import DetectionEngine
from ml_model import MLModel
from prevention import PreventionSystem
from database import Database
from gui import IDPSGUI


class IDPSSystem:
    """
    Système IDPS principal qui orchestre tous les composants
    """
    
    def __init__(self):
        """
        Initialise le système IDPS complet
        """
        print("="*70)
        print(" "*20 + f"IDPS v{config.VERSION}")
        print(" "*15 + "Intrusion Detection & Prevention System")
        print("="*70 + "\n")
        
        # Initialiser le logger
        self.logger = get_logger()
        self.logger.log_event('INFO', f'Démarrage IDPS v{config.VERSION}', 'SYSTEM', 'INIT')
        
        # Variables d'état
        self.running = False
        self.packet_count = 0
        self.attack_count = 0
        
        # Initialiser les composants
        print("Initialisation des composants...")
        
        # 1. Base de données
        if config.ENABLE_DATABASE:
            print("  • Base de données...", end=" ")
            self.database = Database()
            print("✓")
        else:
            self.database = None
        
        # 2. Système de prévention
        print("  • Système de prévention...", end=" ")
        self.prevention = PreventionSystem()
        print("✓")
        
        # 3. Moteur de détection
        print("  • Moteur de détection...", end=" ")
        self.detector = DetectionEngine()
        print("✓")
        
        # 4. Modèle ML
        if config.ENABLE_ML_DETECTION:
            print("  • Modèle ML...", end=" ")
            self.ml_model = MLModel()
            
            # Charger le modèle s'il existe
            if os.path.exists(config.MODEL_PATH):
                if self.ml_model.load_model():
                    print("✓ (modèle chargé)")
                else:
                    print("⚠ (modèle non chargé)")
            else:
                print("⚠ (pas de modèle entraîné)")
                print("\n  ⚠ ATTENTION: Aucun modèle ML trouvé.")
                print("    Exécutez 'python train_model.py' pour entraîner le modèle.\n")
        else:
            self.ml_model = None
        
        # 5. Sniffer de paquets
        print("  • Sniffer de paquets...", end=" ")
        self.sniffer = PacketSniffer(
            interface=config.NETWORK_INTERFACE,
            callback=self.process_packet
        )
        print("✓")
        
        # 6. Interface graphique
        print("  • Interface graphique...", end=" ")
        self.gui = IDPSGUI(self)
        print("✓")
        
        print("\n✓ Tous les composants initialisés\n")
        
        self.logger.log_event('INFO', 'Tous les composants initialisés', 'SYSTEM', 'INIT')
    
    def start(self) -> bool:
        """
        Démarre le système IDPS
        
        Returns:
            bool: True si démarré avec succès
        """
        if self.running:
            self.logger.log_event('WARNING', 'Système déjà en cours', 'SYSTEM', 'START')
            return False
        
        try:
            self.logger.log_event('INFO', 'Démarrage du système IDPS', 'SYSTEM', 'START')
            
            # Démarrer le sniffing
            if config.ENABLE_PACKET_CAPTURE:
                if not self.sniffer.start_sniffing():
                    self.logger.log_event('ERROR', 'Échec du démarrage du sniffer', 'SYSTEM', 'START')
                    self.gui.show_alert('CRITICAL', 'SYSTEM', 'Échec du démarrage - Privilèges insuffisants?')
                    return False
            
            # Démarrer l'auto-unblock
            if config.ENABLE_AUTO_BLOCK:
                self.prevention.start_auto_unblock()
            
            self.running = True
            
            self.logger.log_event('INFO', 'Système IDPS démarré', 'SYSTEM', 'START')
            self.gui.show_alert('INFO', 'SYSTEM', 'Système IDPS démarré avec succès')
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du démarrage du système')
            self.gui.show_alert('CRITICAL', 'SYSTEM', f'Erreur de démarrage: {str(e)}')
            return False
    
    def stop(self) -> bool:
        """
        Arrête le système IDPS proprement
        
        Returns:
            bool: True si arrêté avec succès
        """
        if not self.running:
            return False
        
        try:
            self.logger.log_event('INFO', 'Arrêt du système IDPS', 'SYSTEM', 'STOP')
            
            self.running = False
            
            # Arrêter le sniffing
            if config.ENABLE_PACKET_CAPTURE:
                self.sniffer.stop_sniffing()
            
            # Arrêter l'auto-unblock
            if config.ENABLE_AUTO_BLOCK:
                self.prevention.stop_auto_unblock()
            
            # Fermer la base de données
            if self.database:
                self.database.close()
            
            self.logger.log_event('INFO', 'Système IDPS arrêté', 'SYSTEM', 'STOP')
            self.gui.show_alert('INFO', 'SYSTEM', 'Système IDPS arrêté')
            
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'arrêt du système')
            return False
    
    def process_packet(self, packet_data: Dict[str, Any]) -> None:
        """
        Callback principal pour chaque paquet capturé
        Pipeline: extraire → vérifier blacklist → détecter → prédire ML → logger → bloquer → GUI
        
        Args:
            packet_data: Données du paquet analysé
        """
        try:
            self.packet_count += 1
            
            src_ip = packet_data.get('src_ip')
            if not src_ip:
                return
            
            # 1. Vérifier si l'IP est déjà bloquée
            if self.prevention.is_blocked(src_ip):
                packet_data['status'] = 'Blocked'
                return
            
            # 2. Détection par règles
            attack_type = self.detector.analyze_packet(packet_data)
            
            # 3. Prédiction ML (si pas d'attaque détectée par règles)
            ml_prediction = None
            ml_confidence = 0.0
            
            if not attack_type and self.ml_model and self.ml_model.is_trained:
                # Extraire les features pour le ML
                features = self.ml_model.extract_features_from_packet_history(
                    [packet_data],
                    time_window=1
                )
                
                ml_prediction, ml_confidence = self.ml_model.predict_attack(features)
                
                # Utiliser la prédiction ML si confiance suffisante
                if ml_prediction != 'Normal' and ml_confidence >= config.ML_CONFIDENCE_THRESHOLD:
                    attack_type = ml_prediction
                    
                    # Logger la prédiction ML
                    self.logger.log_ml_prediction(src_ip, ml_prediction, ml_confidence, features)
            
            # 4. Gérer l'attaque si détectée
            if attack_type:
                self.handle_attack(src_ip, attack_type, packet_data)
                packet_data['status'] = 'Attack'
            else:
                packet_data['status'] = 'Normal'
            
            # 5. Enregistrer dans la base de données (échantillonnage pour éviter surcharge)
            if self.database and self.packet_count % 10 == 0:  # 1 paquet sur 10
                self.database.insert_packet(packet_data)
            
            # 6. Mettre à jour l'interface (échantillonnage)
            if self.packet_count % 5 == 0:  # 1 paquet sur 5
                self.gui.update_traffic_table(packet_data)
            
            # 7. Mettre à jour les statistiques
            if self.packet_count % 100 == 0:
                self._update_gui_stats()
        
        except Exception as e:
            self.logger.log_error(e, 'lors du traitement d\'un paquet', src_ip)
    
    def handle_attack(self, ip: str, attack_type: str, packet_data: Dict[str, Any]) -> None:
        """
        Gère une attaque détectée
        
        Args:
            ip: IP de l'attaquant
            attack_type: Type d'attaque
            packet_data: Données du paquet
        """
        try:
            self.attack_count += 1
            
            # Déterminer la sévérité
            if attack_type in ['SYN_Flood', 'ARP_Spoof']:
                severity = 'CRITICAL'
            else:
                severity = 'WARNING'
            
            # Logger l'attaque
            self.logger.log_attack(ip, attack_type, severity, packet_data)
            
            # Afficher l'alerte dans la GUI
            self.gui.show_alert(severity, ip, f'Attaque {attack_type} détectée')
            
            # Enregistrer dans la base de données
            if self.database:
                # Convertir packet_data pour éviter les erreurs de sérialisation
                safe_packet_data = packet_data.copy()
                if 'timestamp' in safe_packet_data and isinstance(safe_packet_data['timestamp'], datetime):
                    safe_packet_data['timestamp'] = safe_packet_data['timestamp'].isoformat()
                
                attack_data = {
                    'timestamp': datetime.now(),
                    'src_ip': ip,
                    'attack_type': attack_type,
                    'severity': severity,
                    'details': safe_packet_data,
                    'blocked': False
                }
                self.database.insert_attack(attack_data)
            
            # Bloquer l'IP si activé
            if config.ENABLE_AUTO_BLOCK:
                # Déterminer si blocage permanent
                permanent = attack_type in config.PERMANENT_BLOCK_ATTACKS
                
                if self.prevention.block_ip(ip, attack_type, permanent=permanent):
                    self.logger.log_blocked_ip(ip, attack_type)
                    self.gui.show_alert('WARNING', ip, f'IP bloquée ({attack_type})')
                    
                    # Mettre à jour la base de données
                    if self.database:
                        self.database.insert_blocked_ip(ip, attack_type, permanent=permanent)
                        # Marquer l'attaque comme ayant entraîné un blocage
                        # (nécessiterait une mise à jour de la dernière attaque insérée)
            
            # Envoyer alerte email si configuré
            if config.EMAIL_ALERTS_ENABLED:
                from utils import send_attack_alert
                send_attack_alert(ip, attack_type, packet_data)
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la gestion d\'une attaque', ip)
    
    def _update_gui_stats(self) -> None:
        """
        Met à jour les statistiques dans la GUI
        """
        try:
            blocked_count = len(self.prevention.get_blocked_ips()) if self.prevention else 0
            
            stats = {
                'packet_count': self.packet_count,
                'attack_count': self.attack_count,
                'blocked_count': blocked_count,
            }
            
            self.gui.update_status(stats)
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la mise à jour des stats GUI')
    
    def run(self) -> None:
        """
        Lance le système IDPS avec l'interface graphique
        """
        try:
            # Afficher un message de bienvenue dans la GUI
            self.gui.show_alert('INFO', 'SYSTEM', f'IDPS v{config.VERSION} initialisé')
            self.gui.show_alert('INFO', 'SYSTEM', 'Cliquez sur "Démarrer la surveillance" pour commencer')
            
            # Lancer la boucle principale de la GUI
            self.gui.mainloop()
        
        except KeyboardInterrupt:
            print("\n\nArrêt demandé par l'utilisateur...")
        
        finally:
            # Arrêter proprement
            if self.running:
                self.stop()
            
            print("\n" + "="*70)
            print(" "*25 + "IDPS ARRÊTÉ")
            print("="*70)
            print(f"\nStatistiques de la session:")
            print(f"  • Paquets analysés: {self.packet_count}")
            print(f"  • Attaques détectées: {self.attack_count}")
            print(f"  • IP bloquées: {len(self.prevention.get_blocked_ips())}")
            print("\nMerci d'avoir utilisé IDPS!\n")


def check_requirements() -> bool:
    """
    Vérifie que toutes les dépendances sont installées
    
    Returns:
        bool: True si tout est OK
    """
    required_modules = [
        'scapy',
        'sklearn',
        'numpy',
        'pandas',
        'joblib',
    ]
    
    missing = []
    
    for module in required_modules:
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    
    if missing:
        print("❌ Modules manquants:")
        for module in missing:
            print(f"  • {module}")
        print("\nInstallez les dépendances avec:")
        print("  pip install -r requirements.txt\n")
        return False
    
    return True


def check_privileges() -> bool:
    """
    Vérifie les privilèges administrateur
    
    Returns:
        bool: True si privilèges OK
    """
    if config.OS_TYPE == "Windows":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            if not is_admin:
                print("⚠ ATTENTION: Ce programme nécessite des privilèges administrateur")
                print("  Relancez en tant qu'administrateur pour activer le blocage d'IP\n")
                return False
        except:
            pass
    
    elif config.OS_TYPE == "Linux":
        import os
        if os.geteuid() != 0:
            print("⚠ ATTENTION: Ce programme nécessite des privilèges root")
            print("  Relancez avec sudo pour activer le blocage d'IP\n")
            return False
    
    return True


def main():
    """
    Fonction principale
    """
    # Vérifier les dépendances
    if not check_requirements():
        sys.exit(1)
    
    # Vérifier les privilèges (warning seulement)
    check_privileges()
    
    # Valider la configuration
    if not config.validate_config():
        print("❌ Configuration invalide")
        sys.exit(1)
    
    # Créer et lancer le système
    try:
        idps = IDPSSystem()
        idps.run()
    
    except Exception as e:
        print(f"\n❌ Erreur fatale: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
