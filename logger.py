"""
Système de journalisation pour l'IDPS
Gère tous les logs du système avec rotation automatique et export
"""

import logging
from logging.handlers import RotatingFileHandler
import os
from datetime import datetime
from typing import Optional, Dict, Any
import json
import config


class CustomFormatter(logging.Formatter):
    """
    Formateur personnalisé pour inclure IP et type d'attaque dans les logs
    """
    
    def format(self, record: logging.LogRecord) -> str:
        """
        Formate un enregistrement de log
        
        Args:
            record: Enregistrement de log
            
        Returns:
            str: Log formaté
        """
        # Ajouter des valeurs par défaut si non présentes
        if not hasattr(record, 'ip'):
            record.ip = 'N/A'
        if not hasattr(record, 'attack_type'):
            record.attack_type = 'N/A'
        
        return super().format(record)


class Logger:
    """
    Classe de gestion des logs du système IDPS
    """
    
    def __init__(self, log_file: str = config.LOG_FILE):
        """
        Initialise le système de logging
        
        Args:
            log_file: Chemin du fichier de log principal
        """
        self.log_file = log_file
        self.attack_log_file = config.ATTACK_LOG_FILE
        self.block_log_file = config.BLOCK_LOG_FILE
        
        # Créer le répertoire de logs s'il n'existe pas
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Initialiser les loggers
        self.main_logger = self._setup_logger(
            'idps_main',
            log_file,
            config.LOG_LEVEL
        )
        
        self.attack_logger = self._setup_logger(
            'idps_attacks',
            self.attack_log_file,
            'INFO'
        )
        
        self.block_logger = self._setup_logger(
            'idps_blocks',
            self.block_log_file,
            'INFO'
        )
        
        self.log_event('INFO', 'Système de logging initialisé', 'SYSTEM', 'INIT')
    
    def _setup_logger(self, name: str, log_file: str, level: str) -> logging.Logger:
        """
        Configure un logger avec rotation de fichiers
        
        Args:
            name: Nom du logger
            log_file: Chemin du fichier de log
            level: Niveau de log (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            
        Returns:
            logging.Logger: Logger configuré
        """
        logger = logging.getLogger(name)
        logger.setLevel(getattr(logging, level.upper()))
        
        # Éviter les doublons de handlers
        if logger.handlers:
            return logger
        
        # Handler avec rotation
        handler = RotatingFileHandler(
            log_file,
            maxBytes=config.LOG_MAX_SIZE,
            backupCount=config.LOG_BACKUP_COUNT,
            encoding='utf-8'
        )
        
        # Formateur personnalisé
        formatter = CustomFormatter(
            fmt='[%(asctime)s] [%(levelname)s] [%(ip)s] [%(attack_type)s] - %(message)s',
            datefmt=config.LOG_DATE_FORMAT
        )
        handler.setFormatter(formatter)
        
        logger.addHandler(handler)
        
        # Ajouter aussi un handler console en mode debug
        if config.DEBUG_MODE:
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(formatter)
            logger.addHandler(console_handler)
        
        return logger
    
    def log_event(
        self,
        level: str,
        message: str,
        ip: str = 'N/A',
        attack_type: str = 'N/A',
        extra_data: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Enregistre un événement dans le log principal
        
        Args:
            level: Niveau de log (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            message: Message à logger
            ip: Adresse IP concernée
            attack_type: Type d'attaque ou d'événement
            extra_data: Données supplémentaires (optionnel)
        """
        extra = {'ip': ip, 'attack_type': attack_type}
        
        log_method = getattr(self.main_logger, level.lower(), self.main_logger.info)
        
        # Ajouter les données supplémentaires au message si présentes
        if extra_data:
            message = f"{message} | Data: {json.dumps(extra_data)}"
        
        log_method(message, extra=extra)
    
    def log_attack(
        self,
        ip: str,
        attack_type: str,
        severity: str = 'WARNING',
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Enregistre une attaque détectée
        
        Args:
            ip: Adresse IP de l'attaquant
            attack_type: Type d'attaque détectée
            severity: Sévérité (INFO, WARNING, CRITICAL)
            details: Détails supplémentaires de l'attaque
        """
        message = f"Attaque détectée: {attack_type}"
        
        if details:
            message += f" | Détails: {json.dumps(details)}"
        
        extra = {'ip': ip, 'attack_type': attack_type}
        
        # Logger dans le fichier principal
        log_method = getattr(self.main_logger, severity.lower(), self.main_logger.warning)
        log_method(message, extra=extra)
        
        # Logger aussi dans le fichier d'attaques
        self.attack_logger.warning(message, extra=extra)
    
    def log_blocked_ip(
        self,
        ip: str,
        reason: str,
        duration: Optional[int] = None,
        permanent: bool = False
    ) -> None:
        """
        Enregistre le blocage d'une IP
        
        Args:
            ip: Adresse IP bloquée
            reason: Raison du blocage
            duration: Durée du blocage en secondes (None si permanent)
            permanent: Si True, blocage permanent
        """
        block_type = "permanent" if permanent else f"temporaire ({duration}s)"
        message = f"IP bloquée ({block_type}): {reason}"
        
        extra = {'ip': ip, 'attack_type': reason}
        
        # Logger dans le fichier principal
        self.main_logger.warning(message, extra=extra)
        
        # Logger dans le fichier de blocages
        self.block_logger.warning(message, extra=extra)
    
    def log_unblocked_ip(self, ip: str, reason: str = 'Expiration') -> None:
        """
        Enregistre le déblocage d'une IP
        
        Args:
            ip: Adresse IP débloquée
            reason: Raison du déblocage
        """
        message = f"IP débloquée: {reason}"
        extra = {'ip': ip, 'attack_type': 'UNBLOCK'}
        
        self.main_logger.info(message, extra=extra)
        self.block_logger.info(message, extra=extra)
    
    def log_packet(
        self,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        flags: Optional[str] = None
    ) -> None:
        """
        Enregistre un paquet capturé (mode debug uniquement)
        
        Args:
            src_ip: IP source
            dst_ip: IP destination
            protocol: Protocole (TCP, UDP, ARP, etc.)
            src_port: Port source
            dst_port: Port destination
            flags: Flags TCP
        """
        if not config.DEBUG_MODE:
            return
        
        message = f"{protocol} {src_ip}"
        if src_port:
            message += f":{src_port}"
        message += f" -> {dst_ip}"
        if dst_port:
            message += f":{dst_port}"
        if flags:
            message += f" [{flags}]"
        
        extra = {'ip': src_ip, 'attack_type': 'PACKET'}
        self.main_logger.debug(message, extra=extra)
    
    def log_ml_prediction(
        self,
        ip: str,
        prediction: str,
        confidence: float,
        features: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Enregistre une prédiction du modèle ML
        
        Args:
            ip: Adresse IP analysée
            prediction: Classe prédite
            confidence: Niveau de confiance (0-1)
            features: Features utilisées pour la prédiction
        """
        message = f"Prédiction ML: {prediction} (confiance: {confidence:.2%})"
        
        if features and config.DEBUG_MODE:
            message += f" | Features: {json.dumps(features)}"
        
        extra = {'ip': ip, 'attack_type': f'ML_{prediction}'}
        
        if prediction != 'Normal':
            self.main_logger.warning(message, extra=extra)
        else:
            self.main_logger.debug(message, extra=extra)
    
    def log_error(
        self,
        error: Exception,
        context: str = '',
        ip: str = 'N/A'
    ) -> None:
        """
        Enregistre une erreur
        
        Args:
            error: Exception levée
            context: Contexte de l'erreur
            ip: IP concernée si applicable
        """
        message = f"Erreur {context}: {type(error).__name__} - {str(error)}"
        extra = {'ip': ip, 'attack_type': 'ERROR'}
        
        self.main_logger.error(message, extra=extra, exc_info=config.DEBUG_MODE)
    
    def export_logs(
        self,
        output_file: str,
        log_type: str = 'all',
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> bool:
        """
        Exporte les logs vers un fichier
        
        Args:
            output_file: Fichier de sortie
            log_type: Type de logs à exporter ('all', 'attacks', 'blocks')
            start_time: Date de début (optionnel)
            end_time: Date de fin (optionnel)
            
        Returns:
            bool: True si l'export a réussi, False sinon
        """
        try:
            # Déterminer le fichier source
            if log_type == 'attacks':
                source_file = self.attack_log_file
            elif log_type == 'blocks':
                source_file = self.block_log_file
            else:
                source_file = self.log_file
            
            # Lire et filtrer les logs
            with open(source_file, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            # Filtrer par date si spécifié
            if start_time or end_time:
                filtered_lines = []
                for line in lines:
                    try:
                        # Extraire la date du log
                        date_str = line[1:20]  # [YYYY-MM-DD HH:MM:SS]
                        log_time = datetime.strptime(date_str, config.LOG_DATE_FORMAT)
                        
                        if start_time and log_time < start_time:
                            continue
                        if end_time and log_time > end_time:
                            continue
                        
                        filtered_lines.append(line)
                    except:
                        # Garder les lignes qui ne peuvent pas être parsées
                        filtered_lines.append(line)
                
                lines = filtered_lines
            
            # Écrire dans le fichier de sortie
            with open(output_file, 'w', encoding='utf-8') as f:
                f.writelines(lines)
            
            self.log_event(
                'INFO',
                f'Logs exportés vers {output_file}',
                'SYSTEM',
                'EXPORT'
            )
            
            return True
            
        except Exception as e:
            self.log_error(e, 'lors de l\'export des logs')
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Récupère des statistiques sur les logs
        
        Returns:
            dict: Statistiques (nombre d'attaques, IP bloquées, etc.)
        """
        stats = {
            'total_events': 0,
            'total_attacks': 0,
            'total_blocks': 0,
            'attack_types': {},
            'top_attackers': {}
        }
        
        try:
            # Compter les événements dans le log principal
            if os.path.exists(self.log_file):
                with open(self.log_file, 'r', encoding='utf-8') as f:
                    stats['total_events'] = sum(1 for _ in f)
            
            # Analyser les attaques
            if os.path.exists(self.attack_log_file):
                with open(self.attack_log_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        stats['total_attacks'] += 1
                        
                        # Extraire le type d'attaque
                        try:
                            attack_type = line.split('[')[3].split(']')[0]
                            stats['attack_types'][attack_type] = \
                                stats['attack_types'].get(attack_type, 0) + 1
                            
                            # Extraire l'IP
                            ip = line.split('[')[2].split(']')[0]
                            stats['top_attackers'][ip] = \
                                stats['top_attackers'].get(ip, 0) + 1
                        except:
                            pass
            
            # Compter les blocages
            if os.path.exists(self.block_log_file):
                with open(self.block_log_file, 'r', encoding='utf-8') as f:
                    stats['total_blocks'] = sum(1 for line in f if 'bloquée' in line)
            
        except Exception as e:
            self.log_error(e, 'lors du calcul des statistiques')
        
        return stats
    
    def clear_logs(self, log_type: str = 'all') -> bool:
        """
        Efface les logs
        
        Args:
            log_type: Type de logs à effacer ('all', 'attacks', 'blocks', 'main')
            
        Returns:
            bool: True si réussi, False sinon
        """
        try:
            files_to_clear = []
            
            if log_type in ['all', 'main']:
                files_to_clear.append(self.log_file)
            if log_type in ['all', 'attacks']:
                files_to_clear.append(self.attack_log_file)
            if log_type in ['all', 'blocks']:
                files_to_clear.append(self.block_log_file)
            
            for file_path in files_to_clear:
                if os.path.exists(file_path):
                    open(file_path, 'w').close()
            
            self.log_event('INFO', f'Logs effacés: {log_type}', 'SYSTEM', 'CLEAR')
            return True
            
        except Exception as e:
            self.log_error(e, 'lors de l\'effacement des logs')
            return False


# Instance globale du logger (singleton)
_logger_instance: Optional[Logger] = None


def get_logger() -> Logger:
    """
    Récupère l'instance globale du logger (pattern singleton)
    
    Returns:
        Logger: Instance du logger
    """
    global _logger_instance
    if _logger_instance is None:
        _logger_instance = Logger()
    return _logger_instance


# Test du module
if __name__ == "__main__":
    print("=== Test du module Logger ===\n")
    
    logger = Logger("test_idps.log")
    
    # Test des différents types de logs
    logger.log_event('INFO', 'Test de log INFO', '192.168.1.100', 'TEST')
    logger.log_event('WARNING', 'Test de log WARNING', '192.168.1.101', 'TEST')
    logger.log_event('ERROR', 'Test de log ERROR', '192.168.1.102', 'TEST')
    
    # Test log d'attaque
    logger.log_attack('192.168.1.200', 'SYN_Flood', 'CRITICAL', {'packets': 150})
    
    # Test log de blocage
    logger.log_blocked_ip('192.168.1.200', 'SYN_Flood', duration=3600)
    
    # Test log de paquet (nécessite DEBUG_MODE)
    logger.log_packet('192.168.1.50', '192.168.1.1', 'TCP', 12345, 80, 'SYN')
    
    # Test statistiques
    stats = logger.get_statistics()
    print(f"\nStatistiques: {json.dumps(stats, indent=2)}")
    
    print("\n✓ Tests terminés - Vérifiez les fichiers de log")
