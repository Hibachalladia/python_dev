"""
Modèle de Machine Learning pour la classification du trafic réseau
Utilise RandomForest pour détecter les attaques
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import StandardScaler
import joblib
import os
from typing import Dict, List, Tuple, Optional, Any
import config
from logger import get_logger


class MLModel:
    """
    Modèle de Machine Learning pour la détection d'intrusions
    """
    
    def __init__(self):
        """
        Initialise le modèle ML
        """
        self.logger = get_logger()
        self.model: Optional[RandomForestClassifier] = None
        self.scaler: Optional[StandardScaler] = None
        self.is_trained = False
        
        # Mapping des classes
        self.class_names = config.ATTACK_CLASSES
        self.reverse_class_map = {v: k for k, v in self.class_names.items()}
        
        # Features utilisées
        self.feature_names = config.ML_FEATURES
        
        self.logger.log_event('INFO', 'Modèle ML initialisé', 'SYSTEM', 'ML')
    
    def prepare_dataset(
        self,
        size: int = config.TRAINING_DATASET_SIZE
    ) -> Tuple[np.ndarray, np.ndarray]:
        """
        Génère un dataset synthétique pour l'entraînement
        
        Args:
            size: Taille du dataset
            
        Returns:
            tuple: (X, y) features et labels
        """
        self.logger.log_event('INFO', f'Génération dataset ({size} échantillons)', 'SYSTEM', 'ML')
        
        np.random.seed(42)
        
        X = []
        y = []
        
        samples_per_class = size // len(self.class_names)
        
        for class_id, class_name in self.class_names.items():
            for _ in range(samples_per_class):
                if class_name == "Normal":
                    # Trafic normal
                    features = self._generate_normal_traffic()
                elif class_name == "SYN_Flood":
                    # SYN Flood
                    features = self._generate_syn_flood()
                elif class_name == "Port_Scan":
                    # Port Scan
                    features = self._generate_port_scan()
                elif class_name == "ARP_Spoof":
                    # ARP Spoofing
                    features = self._generate_arp_spoof()
                elif class_name == "UDP_Flood":
                    # UDP Flood
                    features = self._generate_udp_flood()
                
                X.append(features)
                y.append(class_id)
        
        X = np.array(X)
        y = np.array(y)
        
        # Mélanger le dataset
        indices = np.random.permutation(len(X))
        X = X[indices]
        y = y[indices]
        
        self.logger.log_event(
            'INFO',
            f'Dataset généré: {len(X)} échantillons, {len(self.class_names)} classes',
            'SYSTEM',
            'ML'
        )
        
        return X, y
    
    def _generate_normal_traffic(self) -> List[float]:
        """
        Génère des features pour du trafic normal
        
        Returns:
            list: Features
        """
        return [
            np.random.uniform(1, 20),      # packets_per_second
            np.random.randint(1, 5),       # unique_ports_accessed
            np.random.randint(0, 10),      # syn_count
            np.random.randint(0, 15),      # ack_count
            np.random.randint(0, 3),       # fin_count
            np.random.randint(0, 2),       # rst_count
            np.random.uniform(200, 1500),  # avg_packet_size
            np.random.choice([0, 1]),      # protocol_tcp
            np.random.choice([0, 1]),      # protocol_udp
            0,                             # protocol_arp
        ]
    
    def _generate_syn_flood(self) -> List[float]:
        """
        Génère des features pour une attaque SYN Flood
        
        Returns:
            list: Features
        """
        return [
            np.random.uniform(100, 500),   # packets_per_second (élevé)
            np.random.randint(1, 3),       # unique_ports_accessed (peu)
            np.random.randint(100, 500),   # syn_count (très élevé)
            np.random.randint(0, 5),       # ack_count (faible)
            np.random.randint(0, 2),       # fin_count
            np.random.randint(0, 2),       # rst_count
            np.random.uniform(40, 100),    # avg_packet_size (petit)
            1,                             # protocol_tcp
            0,                             # protocol_udp
            0,                             # protocol_arp
        ]
    
    def _generate_port_scan(self) -> List[float]:
        """
        Génère des features pour un scan de ports
        
        Returns:
            list: Features
        """
        return [
            np.random.uniform(10, 100),    # packets_per_second
            np.random.randint(20, 100),    # unique_ports_accessed (très élevé)
            np.random.randint(20, 100),    # syn_count (élevé)
            np.random.randint(0, 10),      # ack_count (faible)
            np.random.randint(0, 5),       # fin_count
            np.random.randint(10, 50),     # rst_count (élevé)
            np.random.uniform(40, 80),     # avg_packet_size (petit)
            1,                             # protocol_tcp
            0,                             # protocol_udp
            0,                             # protocol_arp
        ]
    
    def _generate_arp_spoof(self) -> List[float]:
        """
        Génère des features pour de l'ARP spoofing
        
        Returns:
            list: Features
        """
        return [
            np.random.uniform(5, 50),      # packets_per_second
            0,                             # unique_ports_accessed
            0,                             # syn_count
            0,                             # ack_count
            0,                             # fin_count
            0,                             # rst_count
            np.random.uniform(40, 70),     # avg_packet_size (petit)
            0,                             # protocol_tcp
            0,                             # protocol_udp
            1,                             # protocol_arp
        ]
    
    def _generate_udp_flood(self) -> List[float]:
        """
        Génère des features pour une attaque UDP Flood
        
        Returns:
            list: Features
        """
        return [
            np.random.uniform(200, 1000),  # packets_per_second (très élevé)
            np.random.randint(1, 5),       # unique_ports_accessed
            0,                             # syn_count
            0,                             # ack_count
            0,                             # fin_count
            0,                             # rst_count
            np.random.uniform(50, 200),    # avg_packet_size
            0,                             # protocol_tcp
            1,                             # protocol_udp
            0,                             # protocol_arp
        ]
    
    def train_model(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        n_estimators: int = 100,
        max_depth: int = 20
    ) -> float:
        """
        Entraîne le modèle RandomForest
        
        Args:
            X_train: Features d'entraînement
            y_train: Labels d'entraînement
            n_estimators: Nombre d'arbres
            max_depth: Profondeur maximale des arbres
            
        Returns:
            float: Accuracy du modèle
        """
        try:
            self.logger.log_event(
                'INFO',
                f'Entraînement du modèle ({len(X_train)} échantillons)',
                'SYSTEM',
                'ML'
            )
            
            # Normalisation des features
            self.scaler = StandardScaler()
            X_train_scaled = self.scaler.fit_transform(X_train)
            
            # Créer et entraîner le modèle
            self.model = RandomForestClassifier(
                n_estimators=n_estimators,
                max_depth=max_depth,
                random_state=42,
                n_jobs=-1,  # Utiliser tous les CPU
                class_weight='balanced'  # Gérer les classes déséquilibrées
            )
            
            self.model.fit(X_train_scaled, y_train)
            
            # Validation croisée
            cv_scores = cross_val_score(
                self.model,
                X_train_scaled,
                y_train,
                cv=5,
                scoring='accuracy'
            )
            
            accuracy = cv_scores.mean()
            self.is_trained = True
            
            self.logger.log_event(
                'INFO',
                f'Modèle entraîné - Accuracy: {accuracy:.2%} (CV std: {cv_scores.std():.2%})',
                'SYSTEM',
                'ML'
            )
            
            return accuracy
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'entraînement du modèle')
            return 0.0
    
    def predict_attack(
        self,
        features: Dict[str, float]
    ) -> Tuple[str, float]:
        """
        Prédit si le trafic est une attaque
        
        Args:
            features: Dictionnaire des features
            
        Returns:
            tuple: (classe_prédite, confiance)
        """
        if not self.is_trained or self.model is None:
            self.logger.log_event('WARNING', 'Modèle non entraîné', 'SYSTEM', 'ML')
            return "Normal", 0.0
        
        try:
            # Convertir le dictionnaire en array dans le bon ordre
            X = np.array([[features.get(f, 0.0) for f in self.feature_names]])
            
            # Normaliser
            X_scaled = self.scaler.transform(X)
            
            # Prédire
            prediction = self.model.predict(X_scaled)[0]
            probabilities = self.model.predict_proba(X_scaled)[0]
            confidence = probabilities[prediction]
            
            class_name = self.class_names[prediction]
            
            return class_name, confidence
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la prédiction')
            return "Normal", 0.0
    
    def evaluate_model(
        self,
        X_test: np.ndarray,
        y_test: np.ndarray
    ) -> Dict[str, Any]:
        """
        Évalue les performances du modèle
        
        Args:
            X_test: Features de test
            y_test: Labels de test
            
        Returns:
            dict: Métriques de performance
        """
        if not self.is_trained or self.model is None:
            self.logger.log_event('WARNING', 'Modèle non entraîné', 'SYSTEM', 'ML')
            return {}
        
        try:
            # Normaliser
            X_test_scaled = self.scaler.transform(X_test)
            
            # Prédire
            y_pred = self.model.predict(X_test_scaled)
            
            # Calculer les métriques
            accuracy = accuracy_score(y_test, y_pred)
            conf_matrix = confusion_matrix(y_test, y_pred)
            class_report = classification_report(
                y_test,
                y_pred,
                target_names=list(self.class_names.values()),
                output_dict=True
            )
            
            # Feature importance
            feature_importance = dict(zip(
                self.feature_names,
                self.model.feature_importances_
            ))
            
            results = {
                'accuracy': accuracy,
                'confusion_matrix': conf_matrix.tolist(),
                'classification_report': class_report,
                'feature_importance': feature_importance,
            }
            
            self.logger.log_event(
                'INFO',
                f'Évaluation - Accuracy: {accuracy:.2%}',
                'SYSTEM',
                'ML'
            )
            
            return results
        
        except Exception as e:
            self.logger.log_error(e, 'lors de l\'évaluation du modèle')
            return {}
    
    def save_model(self, filepath: str = config.MODEL_PATH) -> bool:
        """
        Sauvegarde le modèle
        
        Args:
            filepath: Chemin du fichier
            
        Returns:
            bool: True si succès
        """
        if not self.is_trained or self.model is None:
            self.logger.log_event('WARNING', 'Aucun modèle à sauvegarder', 'SYSTEM', 'ML')
            return False
        
        try:
            # Créer le répertoire si nécessaire
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            
            # Sauvegarder le modèle et le scaler
            model_data = {
                'model': self.model,
                'scaler': self.scaler,
                'feature_names': self.feature_names,
                'class_names': self.class_names,
            }
            
            joblib.dump(model_data, filepath)
            
            self.logger.log_event('INFO', f'Modèle sauvegardé: {filepath}', 'SYSTEM', 'ML')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la sauvegarde du modèle')
            return False
    
    def load_model(self, filepath: str = config.MODEL_PATH) -> bool:
        """
        Charge un modèle existant
        
        Args:
            filepath: Chemin du fichier
            
        Returns:
            bool: True si succès
        """
        if not os.path.exists(filepath):
            self.logger.log_event('WARNING', f'Fichier modèle introuvable: {filepath}', 'SYSTEM', 'ML')
            return False
        
        try:
            # Charger le modèle
            model_data = joblib.load(filepath)
            
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.feature_names = model_data['feature_names']
            self.class_names = model_data['class_names']
            self.is_trained = True
            
            self.logger.log_event('INFO', f'Modèle chargé: {filepath}', 'SYSTEM', 'ML')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors du chargement du modèle')
            return False
    
    def update_model(
        self,
        new_data: np.ndarray,
        new_labels: np.ndarray
    ) -> bool:
        """
        Réentraîne le modèle avec de nouvelles données (apprentissage incrémental)
        
        Args:
            new_data: Nouvelles features
            new_labels: Nouveaux labels
            
        Returns:
            bool: True si succès
        """
        if not self.is_trained or self.model is None:
            self.logger.log_event('WARNING', 'Modèle non entraîné', 'SYSTEM', 'ML')
            return False
        
        try:
            self.logger.log_event(
                'INFO',
                f'Mise à jour du modèle ({len(new_data)} nouveaux échantillons)',
                'SYSTEM',
                'ML'
            )
            
            # Normaliser les nouvelles données
            new_data_scaled = self.scaler.transform(new_data)
            
            # Réentraîner (RandomForest ne supporte pas l'apprentissage incrémental natif,
            # donc on utilise warm_start pour ajouter des arbres)
            self.model.n_estimators += 10  # Ajouter 10 arbres
            self.model.warm_start = True
            self.model.fit(new_data_scaled, new_labels)
            
            self.logger.log_event('INFO', 'Modèle mis à jour', 'SYSTEM', 'ML')
            return True
        
        except Exception as e:
            self.logger.log_error(e, 'lors de la mise à jour du modèle')
            return False
    
    def extract_features_from_packet_history(
        self,
        packet_history: List[Dict[str, Any]],
        time_window: int = 10
    ) -> Dict[str, float]:
        """
        Extrait les features ML à partir d'un historique de paquets
        
        Args:
            packet_history: Liste de paquets
            time_window: Fenêtre de temps en secondes
            
        Returns:
            dict: Features extraites
        """
        if not packet_history:
            return {f: 0.0 for f in self.feature_names}
        
        features = {}
        
        # Compter les paquets par seconde
        features['packets_per_second'] = len(packet_history) / time_window
        
        # Compter les ports uniques
        unique_ports = set()
        syn_count = 0
        ack_count = 0
        fin_count = 0
        rst_count = 0
        packet_sizes = []
        protocol_tcp = 0
        protocol_udp = 0
        protocol_arp = 0
        
        for packet in packet_history:
            # Ports
            if 'dst_port' in packet:
                unique_ports.add(packet['dst_port'])
            
            # Flags TCP
            if packet.get('protocol') == 'TCP':
                protocol_tcp = 1
                flags = packet.get('flags', '')
                if 'SYN' in flags:
                    syn_count += 1
                if 'ACK' in flags:
                    ack_count += 1
                if 'FIN' in flags:
                    fin_count += 1
                if 'RST' in flags:
                    rst_count += 1
            
            # Protocoles
            if packet.get('protocol') == 'UDP':
                protocol_udp = 1
            if packet.get('protocol') == 'ARP':
                protocol_arp = 1
            
            # Taille des paquets
            if 'packet_size' in packet:
                packet_sizes.append(packet['packet_size'])
        
        features['unique_ports_accessed'] = len(unique_ports)
        features['syn_count'] = syn_count
        features['ack_count'] = ack_count
        features['fin_count'] = fin_count
        features['rst_count'] = rst_count
        features['avg_packet_size'] = np.mean(packet_sizes) if packet_sizes else 0
        features['protocol_tcp'] = protocol_tcp
        features['protocol_udp'] = protocol_udp
        features['protocol_arp'] = protocol_arp
        
        return features


# Test du module
if __name__ == "__main__":
    print("=== Test du module MLModel ===\n")
    
    # Créer le modèle
    ml_model = MLModel()
    
    # Générer un dataset
    print("Génération du dataset...")
    X, y = ml_model.prepare_dataset(size=1000)
    print(f"Dataset: {X.shape}, Classes: {np.unique(y)}\n")
    
    # Split train/test
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Entraîner
    print("Entraînement du modèle...")
    accuracy = ml_model.train_model(X_train, y_train)
    print(f"Accuracy (CV): {accuracy:.2%}\n")
    
    # Évaluer
    print("Évaluation sur le test set...")
    results = ml_model.evaluate_model(X_test, y_test)
    print(f"Accuracy (test): {results['accuracy']:.2%}\n")
    
    # Feature importance
    print("Feature importance:")
    for feature, importance in sorted(
        results['feature_importance'].items(),
        key=lambda x: x[1],
        reverse=True
    ):
        print(f"  {feature}: {importance:.4f}")
    
    # Test de prédiction
    print("\nTest de prédiction:")
    test_features = {
        'packets_per_second': 250,
        'unique_ports_accessed': 2,
        'syn_count': 250,
        'ack_count': 3,
        'fin_count': 0,
        'rst_count': 0,
        'avg_packet_size': 60,
        'protocol_tcp': 1,
        'protocol_udp': 0,
        'protocol_arp': 0,
    }
    
    prediction, confidence = ml_model.predict_attack(test_features)
    print(f"Prédiction: {prediction} (confiance: {confidence:.2%})")
    
    # Sauvegarder le modèle
    print("\nSauvegarde du modèle...")
    if ml_model.save_model():
        print("✓ Modèle sauvegardé")
        
        # Tester le chargement
        print("\nTest de chargement...")
        ml_model2 = MLModel()
        if ml_model2.load_model():
            print("✓ Modèle chargé")
            
            # Tester une prédiction avec le modèle chargé
            prediction2, confidence2 = ml_model2.predict_attack(test_features)
            print(f"Prédiction (modèle chargé): {prediction2} (confiance: {confidence2:.2%})")
    
    print("\n✓ Tests terminés")
