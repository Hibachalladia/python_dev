"""
Fonctions utilitaires pour l'IDPS
Validation, formatage, alertes, rapports
"""

import re
import socket
import hashlib
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Optional, List, Dict, Any
import config
from logger import get_logger


def validate_ip(ip_address: str) -> bool:
    """
    Valide le format d'une adresse IP (IPv4)
    
    Args:
        ip_address: Adresse IP à valider
        
    Returns:
        bool: True si valide
    """
    # Pattern IPv4
    ipv4_pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    
    match = re.match(ipv4_pattern, ip_address)
    if not match:
        return False
    
    # Vérifier que chaque octet est entre 0 et 255
    for octet in match.groups():
        if int(octet) > 255:
            return False
    
    return True


def validate_port(port: int) -> bool:
    """
    Valide un numéro de port
    
    Args:
        port: Numéro de port
        
    Returns:
        bool: True si valide
    """
    return 0 <= port <= 65535


def get_local_ip() -> str:
    """
    Obtient l'adresse IP locale de la machine
    
    Returns:
        str: Adresse IP locale
    """
    try:
        # Créer une connexion socket (pas besoin de vraiment se connecter)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"


def get_hostname() -> str:
    """
    Obtient le nom d'hôte de la machine
    
    Returns:
        str: Nom d'hôte
    """
    try:
        return socket.gethostname()
    except Exception:
        return "Unknown"


def format_timestamp(timestamp: datetime, format_str: Optional[str] = None) -> str:
    """
    Formate un timestamp
    
    Args:
        timestamp: Timestamp à formater
        format_str: Format personnalisé (optionnel)
        
    Returns:
        str: Timestamp formaté
    """
    if format_str is None:
        format_str = config.LOG_DATE_FORMAT
    
    try:
        return timestamp.strftime(format_str)
    except Exception:
        return str(timestamp)


def format_duration(seconds: int) -> str:
    """
    Formate une durée en secondes en format lisible
    
    Args:
        seconds: Durée en secondes
        
    Returns:
        str: Durée formatée (ex: "2h 30m 15s")
    """
    if seconds < 60:
        return f"{seconds}s"
    
    minutes = seconds // 60
    seconds = seconds % 60
    
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    
    hours = minutes // 60
    minutes = minutes % 60
    
    if hours < 24:
        return f"{hours}h {minutes}m"
    
    days = hours // 24
    hours = hours % 24
    
    return f"{days}j {hours}h"


def format_bytes(bytes_count: int) -> str:
    """
    Formate une taille en bytes en format lisible
    
    Args:
        bytes_count: Nombre de bytes
        
    Returns:
        str: Taille formatée (ex: "1.5 MB")
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.1f} {unit}"
        bytes_count /= 1024.0
    
    return f"{bytes_count:.1f} PB"


def calculate_hash(data: str, algorithm: str = 'sha256') -> str:
    """
    Calcule le hash d'une chaîne
    
    Args:
        data: Données à hasher
        algorithm: Algorithme (md5, sha1, sha256, sha512)
        
    Returns:
        str: Hash hexadécimal
    """
    try:
        if algorithm == 'md5':
            return hashlib.md5(data.encode()).hexdigest()
        elif algorithm == 'sha1':
            return hashlib.sha1(data.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(data.encode()).hexdigest()
        elif algorithm == 'sha512':
            return hashlib.sha512(data.encode()).hexdigest()
        else:
            return hashlib.sha256(data.encode()).hexdigest()
    except Exception:
        return ""


def send_email_alert(
    recipient: str,
    subject: str,
    message: str,
    html: bool = False
) -> bool:
    """
    Envoie une alerte par email
    
    Args:
        recipient: Adresse email du destinataire
        subject: Sujet de l'email
        message: Corps du message
        html: Si True, message au format HTML
        
    Returns:
        bool: True si envoyé avec succès
    """
    if not config.EMAIL_ALERTS_ENABLED:
        return False
    
    logger = get_logger()
    
    try:
        # Créer le message
        msg = MIMEMultipart('alternative')
        msg['From'] = config.SMTP_FROM
        msg['To'] = recipient
        msg['Subject'] = f"[IDPS Alert] {subject}"
        
        # Ajouter le corps
        if html:
            msg.attach(MIMEText(message, 'html'))
        else:
            msg.attach(MIMEText(message, 'plain'))
        
        # Connexion au serveur SMTP
        with smtplib.SMTP(config.SMTP_SERVER, config.SMTP_PORT) as server:
            server.starttls()
            server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)
            server.send_message(msg)
        
        logger.log_event('INFO', f'Email envoyé à {recipient}', 'SYSTEM', 'EMAIL')
        return True
    
    except Exception as e:
        logger.log_error(e, 'lors de l\'envoi d\'email')
        return False


def send_attack_alert(ip: str, attack_type: str, details: Dict[str, Any]) -> bool:
    """
    Envoie une alerte d'attaque par email
    
    Args:
        ip: IP de l'attaquant
        attack_type: Type d'attaque
        details: Détails de l'attaque
        
    Returns:
        bool: True si envoyé
    """
    if not config.EMAIL_ALERTS_ENABLED or not config.SMTP_TO:
        return False
    
    subject = f"Attaque détectée: {attack_type}"
    
    message = f"""
    Une attaque a été détectée par l'IDPS.
    
    Type d'attaque: {attack_type}
    IP source: {ip}
    Date/Heure: {datetime.now().strftime(config.LOG_DATE_FORMAT)}
    
    Détails:
    {chr(10).join(f'  - {k}: {v}' for k, v in details.items())}
    
    L'IP a été automatiquement bloquée.
    
    ---
    IDPS v{config.VERSION}
    """
    
    # Envoyer à tous les destinataires
    success = True
    for recipient in config.SMTP_TO:
        if not send_email_alert(recipient, subject, message):
            success = False
    
    return success


def generate_report(
    data: Dict[str, Any],
    format_type: str = 'text',
    output_file: Optional[str] = None
) -> Optional[str]:
    """
    Génère un rapport
    
    Args:
        data: Données du rapport
        format_type: Format (text, html, json)
        output_file: Fichier de sortie (optionnel)
        
    Returns:
        str: Contenu du rapport ou None si erreur
    """
    logger = get_logger()
    
    try:
        if format_type == 'text':
            report = _generate_text_report(data)
        elif format_type == 'html':
            report = _generate_html_report(data)
        elif format_type == 'json':
            import json
            report = json.dumps(data, indent=2, ensure_ascii=False)
        else:
            logger.log_event('ERROR', f'Format inconnu: {format_type}', 'SYSTEM', 'REPORT')
            return None
        
        # Sauvegarder si fichier spécifié
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(report)
            logger.log_event('INFO', f'Rapport généré: {output_file}', 'SYSTEM', 'REPORT')
        
        return report
    
    except Exception as e:
        logger.log_error(e, 'lors de la génération du rapport')
        return None


def _generate_text_report(data: Dict[str, Any]) -> str:
    """
    Génère un rapport au format texte
    
    Args:
        data: Données
        
    Returns:
        str: Rapport texte
    """
    lines = []
    lines.append("=" * 70)
    lines.append(" " * 20 + "RAPPORT IDPS")
    lines.append("=" * 70)
    lines.append(f"\nGénéré le: {datetime.now().strftime(config.LOG_DATE_FORMAT)}")
    lines.append(f"Système: {get_hostname()} ({get_local_ip()})")
    lines.append("\n" + "-" * 70)
    
    # Statistiques
    if 'statistics' in data:
        lines.append("\nSTATISTIQUES")
        lines.append("-" * 70)
        for key, value in data['statistics'].items():
            lines.append(f"{key:<30} {value}")
    
    # Attaques détectées
    if 'attacks' in data:
        lines.append("\n\nATTAQUES DÉTECTÉES")
        lines.append("-" * 70)
        for attack in data['attacks']:
            lines.append(f"\n• {attack.get('type', 'Unknown')}")
            lines.append(f"  IP: {attack.get('ip', 'N/A')}")
            lines.append(f"  Date: {attack.get('timestamp', 'N/A')}")
    
    # IP bloquées
    if 'blocked_ips' in data:
        lines.append("\n\nIP BLOQUÉES")
        lines.append("-" * 70)
        for blocked in data['blocked_ips']:
            lines.append(f"\n• {blocked.get('ip', 'N/A')}")
            lines.append(f"  Raison: {blocked.get('reason', 'N/A')}")
            lines.append(f"  Bloquée le: {blocked.get('blocked_at', 'N/A')}")
    
    lines.append("\n" + "=" * 70)
    
    return "\n".join(lines)


def _generate_html_report(data: Dict[str, Any]) -> str:
    """
    Génère un rapport au format HTML
    
    Args:
        data: Données
        
    Returns:
        str: Rapport HTML
    """
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>Rapport IDPS</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                margin: 20px;
                background-color: #f5f5f5;
            }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
                background-color: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }}
            h1 {{
                color: #2c3e50;
                border-bottom: 3px solid #3498db;
                padding-bottom: 10px;
            }}
            h2 {{
                color: #34495e;
                margin-top: 30px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 15px;
            }}
            th, td {{
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #ddd;
            }}
            th {{
                background-color: #3498db;
                color: white;
            }}
            tr:hover {{
                background-color: #f5f5f5;
            }}
            .stat-box {{
                display: inline-block;
                margin: 10px;
                padding: 20px;
                background-color: #ecf0f1;
                border-radius: 5px;
                min-width: 200px;
            }}
            .stat-value {{
                font-size: 2em;
                font-weight: bold;
                color: #3498db;
            }}
            .stat-label {{
                color: #7f8c8d;
                margin-top: 5px;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Rapport IDPS</h1>
            <p><strong>Généré le:</strong> {datetime.now().strftime(config.LOG_DATE_FORMAT)}</p>
            <p><strong>Système:</strong> {get_hostname()} ({get_local_ip()})</p>
    """
    
    # Statistiques
    if 'statistics' in data:
        html += "<h2>Statistiques</h2><div>"
        for key, value in data['statistics'].items():
            html += f"""
            <div class="stat-box">
                <div class="stat-value">{value}</div>
                <div class="stat-label">{key}</div>
            </div>
            """
        html += "</div>"
    
    # Attaques
    if 'attacks' in data and data['attacks']:
        html += """
        <h2>Attaques Détectées</h2>
        <table>
            <tr>
                <th>Type</th>
                <th>IP Source</th>
                <th>Date/Heure</th>
            </tr>
        """
        for attack in data['attacks']:
            html += f"""
            <tr>
                <td>{attack.get('type', 'Unknown')}</td>
                <td>{attack.get('ip', 'N/A')}</td>
                <td>{attack.get('timestamp', 'N/A')}</td>
            </tr>
            """
        html += "</table>"
    
    # IP bloquées
    if 'blocked_ips' in data and data['blocked_ips']:
        html += """
        <h2>IP Bloquées</h2>
        <table>
            <tr>
                <th>IP</th>
                <th>Raison</th>
                <th>Bloquée le</th>
                <th>Type</th>
            </tr>
        """
        for blocked in data['blocked_ips']:
            block_type = "Permanent" if blocked.get('permanent') else "Temporaire"
            html += f"""
            <tr>
                <td>{blocked.get('ip', 'N/A')}</td>
                <td>{blocked.get('reason', 'N/A')}</td>
                <td>{blocked.get('blocked_at', 'N/A')}</td>
                <td>{block_type}</td>
            </tr>
            """
        html += "</table>"
    
    html += """
        </div>
    </body>
    </html>
    """
    
    return html


def truncate_string(text: str, max_length: int = 50, suffix: str = "...") -> str:
    """
    Tronque une chaîne si elle est trop longue
    
    Args:
        text: Texte à tronquer
        max_length: Longueur maximale
        suffix: Suffixe à ajouter si tronqué
        
    Returns:
        str: Texte tronqué
    """
    if len(text) <= max_length:
        return text
    
    return text[:max_length - len(suffix)] + suffix


# Test du module
if __name__ == "__main__":
    print("=== Test du module Utils ===\n")
    
    # Test validation IP
    print("Test 1: Validation IP")
    test_ips = ["192.168.1.1", "256.1.1.1", "invalid", "10.0.0.1"]
    for ip in test_ips:
        print(f"  {ip:<20} {'✓' if validate_ip(ip) else '✗'}")
    
    # Test IP locale
    print(f"\nTest 2: IP locale")
    print(f"  {get_local_ip()}")
    
    # Test hostname
    print(f"\nTest 3: Hostname")
    print(f"  {get_hostname()}")
    
    # Test formatage durée
    print(f"\nTest 4: Formatage durée")
    durations = [30, 90, 3600, 7200, 86400, 172800]
    for duration in durations:
        print(f"  {duration}s → {format_duration(duration)}")
    
    # Test formatage bytes
    print(f"\nTest 5: Formatage bytes")
    sizes = [100, 1024, 1048576, 1073741824]
    for size in sizes:
        print(f"  {size} → {format_bytes(size)}")
    
    # Test hash
    print(f"\nTest 6: Hash")
    data = "test_data_123"
    print(f"  MD5: {calculate_hash(data, 'md5')}")
    print(f"  SHA256: {calculate_hash(data, 'sha256')}")
    
    # Test génération rapport
    print(f"\nTest 7: Génération rapport")
    report_data = {
        'statistics': {
            'Total paquets': 1000,
            'Attaques détectées': 5,
            'IP bloquées': 3,
        },
        'attacks': [
            {'type': 'SYN_Flood', 'ip': '192.168.1.100', 'timestamp': '2024-01-01 12:00:00'},
        ],
        'blocked_ips': [
            {'ip': '192.168.1.100', 'reason': 'SYN_Flood', 'blocked_at': '2024-01-01 12:00:00', 'permanent': False},
        ],
    }
    
    report = generate_report(report_data, 'text')
    if report:
        print("  ✓ Rapport texte généré")
        print(report[:200] + "...")
    
    print("\n✓ Tests terminés")
