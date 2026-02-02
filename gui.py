"""
Interface graphique Tkinter pour l'IDPS
Affiche le trafic en temps réel, les alertes et la gestion de la blacklist
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
from typing import Optional, Callable, Dict, Any, List
from datetime import datetime
import threading
import config
from utils import format_timestamp, format_duration, validate_ip


class IDPSGUI:
    """
    Interface graphique principale de l'IDPS
    """
    
    def __init__(self, idps_system: Any):
        """
        Initialise l'interface graphique
        
        Args:
            idps_system: Instance du système IDPS principal
        """
        self.idps_system = idps_system
        self.root = tk.Tk()
        self.root.title(config.GUI_TITLE)
        self.root.geometry(f"{config.GUI_WIDTH}x{config.GUI_HEIGHT}")
        
        # Variables
        self.is_running = tk.BooleanVar(value=False)
        self.packet_count_var = tk.StringVar(value="0")
        self.attack_count_var = tk.StringVar(value="0")
        self.blocked_count_var = tk.StringVar(value="0")
        
        # Listes de données
        self.traffic_data: List[Dict[str, Any]] = []
        self.alert_data: List[Dict[str, Any]] = []
        
        # Créer l'interface
        self._create_widgets()
        
        # Thread de mise à jour
        self.update_thread: Optional[threading.Thread] = None
        self.updating = False
        
        # Démarrer la mise à jour périodique
        self._start_periodic_update()
    
    def _create_widgets(self) -> None:
        """
        Crée tous les widgets de l'interface
        """
        # Style
        style = ttk.Style()
        style.theme_use('clam')
        
        # Frame principal
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configuration du grid
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(1, weight=1)
        
        # 1. Zone de statut (en haut)
        self._create_status_section(main_frame)
        
        # 2. Notebook pour les onglets
        notebook = ttk.Notebook(main_frame)
        notebook.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=10)
        
        # Onglet 1: Trafic
        traffic_frame = ttk.Frame(notebook)
        notebook.add(traffic_frame, text="Trafic Réseau")
        self._create_traffic_section(traffic_frame)
        
        # Onglet 2: Alertes
        alerts_frame = ttk.Frame(notebook)
        notebook.add(alerts_frame, text="Alertes")
        self._create_alerts_section(alerts_frame)
        
        # Onglet 3: Blacklist
        blacklist_frame = ttk.Frame(notebook)
        notebook.add(blacklist_frame, text="IP Bloquées")
        self._create_blacklist_section(blacklist_frame)
        
        # Onglet 4: Statistiques
        stats_frame = ttk.Frame(notebook)
        notebook.add(stats_frame, text="Statistiques")
        self._create_stats_section(stats_frame)
        
        # 3. Boutons de contrôle (en bas)
        self._create_control_buttons(main_frame)
    
    def _create_status_section(self, parent: ttk.Frame) -> None:
        """
        Crée la section de statut
        
        Args:
            parent: Frame parent
        """
        status_frame = ttk.LabelFrame(parent, text="Statut du Système", padding="10")
        status_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        # Indicateur ON/OFF
        self.status_label = tk.Label(
            status_frame,
            text="● ARRÊTÉ",
            font=("Arial", 14, "bold"),
            fg="red"
        )
        self.status_label.grid(row=0, column=0, padx=10)
        
        # Statistiques
        ttk.Label(
            status_frame,
            text="Paquets analysés:",
            font=("Arial", 10)
        ).grid(row=0, column=1, padx=10)
        
        ttk.Label(
            status_frame,
            textvariable=self.packet_count_var,
            font=("Arial", 10, "bold"),
            foreground="blue"
        ).grid(row=0, column=2)
        
        ttk.Label(
            status_frame,
            text="Attaques détectées:",
            font=("Arial", 10)
        ).grid(row=0, column=3, padx=10)
        
        ttk.Label(
            status_frame,
            textvariable=self.attack_count_var,
            font=("Arial", 10, "bold"),
            foreground="orange"
        ).grid(row=0, column=4)
        
        ttk.Label(
            status_frame,
            text="IP bloquées:",
            font=("Arial", 10)
        ).grid(row=0, column=5, padx=10)
        
        ttk.Label(
            status_frame,
            textvariable=self.blocked_count_var,
            font=("Arial", 10, "bold"),
            foreground="red"
        ).grid(row=0, column=6)
    
    def _create_traffic_section(self, parent: ttk.Frame) -> None:
        """
        Crée la section de trafic réseau
        
        Args:
            parent: Frame parent
        """
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        
        # Tableau de trafic
        columns = ("Timestamp", "IP Source", "IP Dest", "Port", "Protocole", "Status")
        
        self.traffic_tree = ttk.Treeview(
            parent,
            columns=columns,
            show="headings",
            height=15
        )
        
        # Configuration des colonnes
        self.traffic_tree.heading("Timestamp", text="Timestamp")
        self.traffic_tree.heading("IP Source", text="IP Source")
        self.traffic_tree.heading("IP Dest", text="IP Dest")
        self.traffic_tree.heading("Port", text="Port")
        self.traffic_tree.heading("Protocole", text="Protocole")
        self.traffic_tree.heading("Status", text="Status")
        
        self.traffic_tree.column("Timestamp", width=150)
        self.traffic_tree.column("IP Source", width=120)
        self.traffic_tree.column("IP Dest", width=120)
        self.traffic_tree.column("Port", width=80)
        self.traffic_tree.column("Protocole", width=100)
        self.traffic_tree.column("Status", width=100)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=self.traffic_tree.yview)
        self.traffic_tree.configure(yscrollcommand=scrollbar.set)
        
        # Grid
        self.traffic_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        # Tags pour coloration
        self.traffic_tree.tag_configure("normal", background="white")
        self.traffic_tree.tag_configure("suspicious", background="#fff3cd")
        self.traffic_tree.tag_configure("attack", background="#f8d7da")
    
    def _create_alerts_section(self, parent: ttk.Frame) -> None:
        """
        Crée la section des alertes
        
        Args:
            parent: Frame parent
        """
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        
        # Zone de texte pour les alertes
        self.alerts_text = scrolledtext.ScrolledText(
            parent,
            wrap=tk.WORD,
            height=20,
            font=("Courier", 9)
        )
        self.alerts_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Tags pour coloration
        self.alerts_text.tag_config("INFO", foreground=config.ALERT_COLORS["INFO"])
        self.alerts_text.tag_config("WARNING", foreground=config.ALERT_COLORS["WARNING"])
        self.alerts_text.tag_config("CRITICAL", foreground=config.ALERT_COLORS["CRITICAL"])
        
        # Bouton pour effacer
        ttk.Button(
            parent,
            text="Effacer les alertes",
            command=self._clear_alerts
        ).grid(row=1, column=0, pady=5)
    
    def _create_blacklist_section(self, parent: ttk.Frame) -> None:
        """
        Crée la section de gestion de la blacklist
        
        Args:
            parent: Frame parent
        """
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        
        # Tableau des IP bloquées
        columns = ("IP", "Raison", "Bloquée le", "Durée", "Type")
        
        self.blacklist_tree = ttk.Treeview(
            parent,
            columns=columns,
            show="headings",
            height=15
        )
        
        # Configuration des colonnes
        self.blacklist_tree.heading("IP", text="Adresse IP")
        self.blacklist_tree.heading("Raison", text="Raison")
        self.blacklist_tree.heading("Bloquée le", text="Bloquée le")
        self.blacklist_tree.heading("Durée", text="Durée")
        self.blacklist_tree.heading("Type", text="Type")
        
        self.blacklist_tree.column("IP", width=120)
        self.blacklist_tree.column("Raison", width=150)
        self.blacklist_tree.column("Bloquée le", width=150)
        self.blacklist_tree.column("Durée", width=100)
        self.blacklist_tree.column("Type", width=100)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=self.blacklist_tree.yview)
        self.blacklist_tree.configure(yscrollcommand=scrollbar.set)
        
        # Grid
        self.blacklist_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        
        # Boutons
        button_frame = ttk.Frame(parent)
        button_frame.grid(row=1, column=0, columnspan=2, pady=5)
        
        ttk.Button(
            button_frame,
            text="Bloquer IP manuellement",
            command=self._manual_block_dialog
        ).grid(row=0, column=0, padx=5)
        
        ttk.Button(
            button_frame,
            text="Débloquer IP sélectionnée",
            command=self._unblock_selected
        ).grid(row=0, column=1, padx=5)
        
        ttk.Button(
            button_frame,
            text="Rafraîchir",
            command=self.refresh_blacklist
        ).grid(row=0, column=2, padx=5)
    
    def _create_stats_section(self, parent: ttk.Frame) -> None:
        """
        Crée la section des statistiques
        
        Args:
            parent: Frame parent
        """
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
        
        # Zone de texte pour les statistiques
        self.stats_text = scrolledtext.ScrolledText(
            parent,
            wrap=tk.WORD,
            height=20,
            font=("Courier", 10)
        )
        self.stats_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        
        # Bouton rafraîchir
        ttk.Button(
            parent,
            text="Rafraîchir les statistiques",
            command=self._update_statistics
        ).grid(row=1, column=0, pady=5)
    
    def _create_control_buttons(self, parent: ttk.Frame) -> None:
        """
        Crée les boutons de contrôle
        
        Args:
            parent: Frame parent
        """
        button_frame = ttk.Frame(parent)
        button_frame.grid(row=2, column=0, pady=10)
        
        # Bouton Start/Stop
        self.start_stop_button = ttk.Button(
            button_frame,
            text="▶ Démarrer la surveillance",
            command=self._toggle_monitoring,
            width=25
        )
        self.start_stop_button.grid(row=0, column=0, padx=5)
        
        # Bouton Export Logs
        ttk.Button(
            button_frame,
            text="📄 Exporter les logs",
            command=self._export_logs_dialog,
            width=20
        ).grid(row=0, column=1, padx=5)
        
        # Bouton Clear Dashboard
        ttk.Button(
            button_frame,
            text="🗑 Effacer le tableau",
            command=self._clear_dashboard,
            width=20
        ).grid(row=0, column=2, padx=5)
        
        # Bouton Train ML
        ttk.Button(
            button_frame,
            text="🤖 Entraîner le modèle ML",
            command=self._train_ml_dialog,
            width=25
        ).grid(row=0, column=3, padx=5)
    
    def _toggle_monitoring(self) -> None:
        """
        Démarre ou arrête la surveillance
        """
        if self.is_running.get():
            # Arrêter
            if hasattr(self.idps_system, 'stop'):
                self.idps_system.stop()
            
            self.is_running.set(False)
            self.status_label.config(text="● ARRÊTÉ", fg="red")
            self.start_stop_button.config(text="▶ Démarrer la surveillance")
            self.show_alert("INFO", "SYSTEM", "Surveillance arrêtée")
        else:
            # Démarrer
            if hasattr(self.idps_system, 'start'):
                self.idps_system.start()
            
            self.is_running.set(True)
            self.status_label.config(text="● EN COURS", fg="green")
            self.start_stop_button.config(text="⏸ Arrêter la surveillance")
            self.show_alert("INFO", "SYSTEM", "Surveillance démarrée")
    
    def update_traffic_table(self, packet_data: Dict[str, Any]) -> None:
        """
        Ajoute une ligne au tableau de trafic
        
        Args:
            packet_data: Données du paquet
        """
        # Limiter le nombre de lignes
        if len(self.traffic_data) >= config.GUI_MAX_TRAFFIC_ROWS:
            self.traffic_data.pop(0)
            # Supprimer la première ligne du tableau
            items = self.traffic_tree.get_children()
            if items:
                self.traffic_tree.delete(items[0])
        
        # Ajouter aux données
        self.traffic_data.append(packet_data)
        
        # Extraire les informations
        timestamp = format_timestamp(packet_data.get('timestamp', datetime.now()))
        src_ip = packet_data.get('src_ip', 'N/A')
        dst_ip = packet_data.get('dst_ip', 'N/A')
        port = packet_data.get('dst_port', 'N/A')
        protocol = packet_data.get('protocol', 'N/A')
        status = packet_data.get('status', 'Normal')
        
        # Déterminer le tag (couleur)
        if status == 'Attack':
            tag = 'attack'
        elif status == 'Suspicious':
            tag = 'suspicious'
        else:
            tag = 'normal'
        
        # Ajouter au tableau
        self.traffic_tree.insert(
            '',
            'end',
            values=(timestamp, src_ip, dst_ip, port, protocol, status),
            tags=(tag,)
        )
        
        # Scroller vers le bas
        self.traffic_tree.yview_moveto(1.0)
    
    def show_alert(self, alert_type: str, ip: str, message: str) -> None:
        """
        Affiche une alerte
        
        Args:
            alert_type: Type d'alerte (INFO, WARNING, CRITICAL)
            ip: IP concernée
            message: Message
        """
        # Limiter le nombre d'alertes
        if len(self.alert_data) >= config.GUI_MAX_ALERTS:
            self.alert_data.pop(0)
        
        # Ajouter aux données
        alert = {
            'type': alert_type,
            'ip': ip,
            'message': message,
            'timestamp': datetime.now()
        }
        self.alert_data.append(alert)
        
        # Formater l'alerte
        timestamp = format_timestamp(alert['timestamp'])
        alert_text = f"[{timestamp}] [{alert_type}] [{ip}] {message}\n"
        
        # Ajouter au texte
        self.alerts_text.insert('end', alert_text, alert_type)
        self.alerts_text.see('end')
    
    def update_status(self, stats: Dict[str, Any]) -> None:
        """
        Met à jour les statistiques de statut
        
        Args:
            stats: Statistiques
        """
        self.packet_count_var.set(str(stats.get('packet_count', 0)))
        self.attack_count_var.set(str(stats.get('attack_count', 0)))
        self.blocked_count_var.set(str(stats.get('blocked_count', 0)))
    
    def refresh_blacklist(self) -> None:
        """
        Rafraîchit le tableau de la blacklist
        """
        # Effacer le tableau
        for item in self.blacklist_tree.get_children():
            self.blacklist_tree.delete(item)
        
        # Récupérer les IP bloquées
        if hasattr(self.idps_system, 'prevention'):
            blocked_ips = self.idps_system.prevention.get_blocked_ips()
            
            for entry in blocked_ips:
                ip = entry.get('ip', 'N/A')
                reason = entry.get('reason', 'N/A')
                blocked_at = entry.get('blocked_at', 'N/A')
                duration = entry.get('duration')
                permanent = entry.get('permanent', False)
                
                duration_str = "Permanent" if permanent else format_duration(duration) if duration else "N/A"
                type_str = "Permanent" if permanent else "Temporaire"
                
                self.blacklist_tree.insert(
                    '',
                    'end',
                    values=(ip, reason, blocked_at, duration_str, type_str)
                )
            
            # Mettre à jour le compteur
            self.blocked_count_var.set(str(len(blocked_ips)))
    
    def _manual_block_dialog(self) -> None:
        """
        Dialogue pour bloquer une IP manuellement
        """
        dialog = tk.Toplevel(self.root)
        dialog.title("Bloquer une IP")
        dialog.geometry("400x250")
        
        ttk.Label(dialog, text="Adresse IP:").grid(row=0, column=0, padx=10, pady=10, sticky=tk.W)
        ip_entry = ttk.Entry(dialog, width=30)
        ip_entry.grid(row=0, column=1, padx=10, pady=10)
        
        ttk.Label(dialog, text="Raison:").grid(row=1, column=0, padx=10, pady=10, sticky=tk.W)
        reason_entry = ttk.Entry(dialog, width=30)
        reason_entry.grid(row=1, column=1, padx=10, pady=10)
        reason_entry.insert(0, "Blocage manuel")
        
        ttk.Label(dialog, text="Durée (secondes):").grid(row=2, column=0, padx=10, pady=10, sticky=tk.W)
        duration_entry = ttk.Entry(dialog, width=30)
        duration_entry.grid(row=2, column=1, padx=10, pady=10)
        duration_entry.insert(0, "3600")
        
        permanent_var = tk.BooleanVar()
        ttk.Checkbutton(
            dialog,
            text="Blocage permanent",
            variable=permanent_var
        ).grid(row=3, column=0, columnspan=2, pady=10)
        
        def block():
            ip = ip_entry.get().strip()
            reason = reason_entry.get().strip()
            duration_str = duration_entry.get().strip()
            permanent = permanent_var.get()
            
            if not validate_ip(ip):
                messagebox.showerror("Erreur", "Adresse IP invalide")
                return
            
            try:
                duration = None if permanent else int(duration_str)
            except ValueError:
                messagebox.showerror("Erreur", "Durée invalide")
                return
            
            if hasattr(self.idps_system, 'prevention'):
                if self.idps_system.prevention.block_ip(ip, reason, duration, permanent):
                    messagebox.showinfo("Succès", f"IP {ip} bloquée")
                    self.refresh_blacklist()
                    dialog.destroy()
                else:
                    messagebox.showerror("Erreur", "Échec du blocage")
        
        ttk.Button(dialog, text="Bloquer", command=block).grid(row=4, column=0, columnspan=2, pady=10)
    
    def _unblock_selected(self) -> None:
        """
        Débloque l'IP sélectionnée
        """
        selection = self.blacklist_tree.selection()
        if not selection:
            messagebox.showwarning("Attention", "Sélectionnez une IP à débloquer")
            return
        
        item = self.blacklist_tree.item(selection[0])
        ip = item['values'][0]
        
        if messagebox.askyesno("Confirmation", f"Débloquer l'IP {ip} ?"):
            if hasattr(self.idps_system, 'prevention'):
                if self.idps_system.prevention.unblock_ip(ip):
                    messagebox.showinfo("Succès", f"IP {ip} débloquée")
                    self.refresh_blacklist()
                else:
                    messagebox.showerror("Erreur", "Échec du déblocage")
    
    def _clear_alerts(self) -> None:
        """
        Efface les alertes
        """
        self.alerts_text.delete('1.0', 'end')
        self.alert_data.clear()
    
    def _clear_dashboard(self) -> None:
        """
        Efface le tableau de trafic
        """
        if messagebox.askyesno("Confirmation", "Effacer tout le tableau de trafic ?"):
            for item in self.traffic_tree.get_children():
                self.traffic_tree.delete(item)
            self.traffic_data.clear()
    
    def _export_logs_dialog(self) -> None:
        """
        Dialogue d'export des logs
        """
        filename = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("All files", "*.*")]
        )
        
        if filename and hasattr(self.idps_system, 'logger'):
            if self.idps_system.logger.export_logs(filename):
                messagebox.showinfo("Succès", f"Logs exportés vers {filename}")
            else:
                messagebox.showerror("Erreur", "Échec de l'export")
    
    def _train_ml_dialog(self) -> None:
        """
        Dialogue d'entraînement du modèle ML
        """
        if messagebox.askyesno(
            "Entraînement ML",
            "Entraîner le modèle ML ?\n\nCela peut prendre quelques secondes..."
        ):
            # TODO: Implémenter l'entraînement en arrière-plan
            messagebox.showinfo("Info", "Fonctionnalité à implémenter dans main.py")
    
    def _update_statistics(self) -> None:
        """
        Met à jour les statistiques
        """
        self.stats_text.delete('1.0', 'end')
        
        stats_text = "="*60 + "\n"
        stats_text += " "*20 + "STATISTIQUES IDPS\n"
        stats_text += "="*60 + "\n\n"
        
        # Statistiques du sniffer
        if hasattr(self.idps_system, 'sniffer'):
            stats = self.idps_system.sniffer.get_statistics()
            stats_text += "CAPTURE DE PAQUETS\n"
            stats_text += "-"*60 + "\n"
            for key, value in stats.items():
                stats_text += f"{key:<30} {value}\n"
            stats_text += "\n"
        
        # Statistiques de détection
        if hasattr(self.idps_system, 'detector'):
            stats = self.idps_system.detector.get_statistics()
            stats_text += "DÉTECTION D'ATTAQUES\n"
            stats_text += "-"*60 + "\n"
            for key, value in stats.items():
                stats_text += f"{key:<30} {value}\n"
            stats_text += "\n"
        
        # Statistiques de prévention
        if hasattr(self.idps_system, 'prevention'):
            stats = self.idps_system.prevention.get_statistics()
            stats_text += "PRÉVENTION\n"
            stats_text += "-"*60 + "\n"
            for key, value in stats.items():
                if isinstance(value, dict):
                    stats_text += f"{key}:\n"
                    for k, v in value.items():
                        stats_text += f"  {k:<28} {v}\n"
                else:
                    stats_text += f"{key:<30} {value}\n"
        
        self.stats_text.insert('1.0', stats_text)
    
    def _start_periodic_update(self) -> None:
        """
        Démarre la mise à jour périodique de l'interface
        """
        def update_loop():
            while self.updating:
                try:
                    # Rafraîchir la blacklist
                    self.root.after(0, self.refresh_blacklist)
                    
                    # Rafraîchir les statistiques si l'onglet est visible
                    # (à optimiser selon les besoins)
                    
                    # Attendre l'intervalle
                    import time
                    time.sleep(config.GUI_REFRESH_INTERVAL / 1000)
                except:
                    pass
        
        self.updating = True
        self.update_thread = threading.Thread(target=update_loop, daemon=True)
        self.update_thread.start()
    
    def mainloop(self) -> None:
        """
        Lance la boucle principale de l'interface
        """
        try:
            self.root.mainloop()
        finally:
            self.updating = False
            if self.update_thread:
                self.update_thread.join(timeout=1)


# Test du module
if __name__ == "__main__":
    print("=== Test du module GUI ===\n")
    
    # Mock du système IDPS pour les tests
    class MockIDPS:
        def __init__(self):
            self.running = False
        
        def start(self):
            self.running = True
            print("Mock: Système démarré")
        
        def stop(self):
            self.running = False
            print("Mock: Système arrêté")
    
    mock_system = MockIDPS()
    gui = IDPSGUI(mock_system)
    
    # Ajouter quelques données de test
    from datetime import datetime
    
    test_packets = [
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.1',
            'dst_port': 80,
            'protocol': 'TCP',
            'status': 'Normal'
        },
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.200',
            'dst_ip': '192.168.1.1',
            'dst_port': 443,
            'protocol': 'TCP',
            'status': 'Suspicious'
        },
    ]
    
    for packet in test_packets:
        gui.update_traffic_table(packet)
    
    gui.show_alert('INFO', 'SYSTEM', 'Interface de test lancée')
    gui.show_alert('WARNING', '192.168.1.200', 'Trafic suspect détecté')
    
    print("Interface graphique lancée en mode test")
    print("Fermez la fenêtre pour terminer")
    
    gui.mainloop()
