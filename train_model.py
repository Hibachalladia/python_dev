"""
Script d'entraînement du modèle ML pour l'IDPS
Génère un dataset, entraîne le modèle et affiche les performances
"""

import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix
import sys
import os

# Ajouter le répertoire parent au path pour importer les modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ml_model import MLModel
import config


def plot_confusion_matrix(cm, class_names, save_path='confusion_matrix.png'):
    """
    Affiche et sauvegarde la matrice de confusion
    
    Args:
        cm: Matrice de confusion
        class_names: Noms des classes
        save_path: Chemin de sauvegarde
    """
    plt.figure(figsize=(10, 8))
    sns.heatmap(
        cm,
        annot=True,
        fmt='d',
        cmap='Blues',
        xticklabels=class_names,
        yticklabels=class_names,
        cbar_kws={'label': 'Nombre de prédictions'}
    )
    plt.title('Matrice de Confusion - IDPS ML Model', fontsize=16, fontweight='bold')
    plt.ylabel('Vraie Classe', fontsize=12)
    plt.xlabel('Classe Prédite', fontsize=12)
    plt.tight_layout()
    
    # Sauvegarder
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"✓ Matrice de confusion sauvegardée: {save_path}")
    
    # Afficher
    plt.show()


def plot_feature_importance(feature_importance, save_path='feature_importance.png'):
    """
    Affiche et sauvegarde l'importance des features
    
    Args:
        feature_importance: Dictionnaire {feature: importance}
        save_path: Chemin de sauvegarde
    """
    # Trier par importance
    sorted_features = sorted(
        feature_importance.items(),
        key=lambda x: x[1],
        reverse=True
    )
    
    features = [f[0] for f in sorted_features]
    importances = [f[1] for f in sorted_features]
    
    plt.figure(figsize=(12, 6))
    bars = plt.barh(features, importances, color='steelblue')
    
    # Colorer les 3 features les plus importantes
    for i in range(min(3, len(bars))):
        bars[-(i+1)].set_color('darkred')
    
    plt.xlabel('Importance', fontsize=12)
    plt.title('Importance des Features - IDPS ML Model', fontsize=16, fontweight='bold')
    plt.tight_layout()
    
    # Sauvegarder
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"✓ Feature importance sauvegardée: {save_path}")
    
    # Afficher
    plt.show()


def plot_class_distribution(y, class_names, save_path='class_distribution.png'):
    """
    Affiche la distribution des classes
    
    Args:
        y: Labels
        class_names: Noms des classes
        save_path: Chemin de sauvegarde
    """
    unique, counts = np.unique(y, return_counts=True)
    
    plt.figure(figsize=(10, 6))
    bars = plt.bar([class_names[i] for i in unique], counts, color='teal', alpha=0.7)
    
    # Ajouter les valeurs sur les barres
    for bar in bars:
        height = bar.get_height()
        plt.text(
            bar.get_x() + bar.get_width()/2.,
            height,
            f'{int(height)}',
            ha='center',
            va='bottom',
            fontsize=10
        )
    
    plt.xlabel('Classe', fontsize=12)
    plt.ylabel('Nombre d\'échantillons', fontsize=12)
    plt.title('Distribution des Classes - Dataset', fontsize=16, fontweight='bold')
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    
    # Sauvegarder
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"✓ Distribution des classes sauvegardée: {save_path}")
    
    # Afficher
    plt.show()


def print_classification_report(report):
    """
    Affiche le rapport de classification de manière formatée
    
    Args:
        report: Rapport de classification (dict)
    """
    print("\n" + "="*70)
    print("RAPPORT DE CLASSIFICATION")
    print("="*70)
    
    # En-tête
    print(f"{'Classe':<20} {'Precision':<12} {'Recall':<12} {'F1-Score':<12} {'Support':<10}")
    print("-"*70)
    
    # Métriques par classe
    for class_name in config.ATTACK_CLASSES.values():
        if class_name in report:
            metrics = report[class_name]
            print(
                f"{class_name:<20} "
                f"{metrics['precision']:<12.2%} "
                f"{metrics['recall']:<12.2%} "
                f"{metrics['f1-score']:<12.2%} "
                f"{int(metrics['support']):<10}"
            )
    
    print("-"*70)
    
    # Métriques globales
    if 'accuracy' in report:
        print(f"{'Accuracy':<20} {'':<12} {'':<12} {report['accuracy']:<12.2%} {int(report['macro avg']['support']):<10}")
    
    if 'macro avg' in report:
        macro = report['macro avg']
        print(
            f"{'Macro Avg':<20} "
            f"{macro['precision']:<12.2%} "
            f"{macro['recall']:<12.2%} "
            f"{macro['f1-score']:<12.2%} "
            f"{int(macro['support']):<10}"
        )
    
    if 'weighted avg' in report:
        weighted = report['weighted avg']
        print(
            f"{'Weighted Avg':<20} "
            f"{weighted['precision']:<12.2%} "
            f"{weighted['recall']:<12.2%} "
            f"{weighted['f1-score']:<12.2%} "
            f"{int(weighted['support']):<10}"
        )
    
    print("="*70 + "\n")


def main():
    """
    Fonction principale d'entraînement
    """
    print("="*70)
    print(" "*15 + "ENTRAÎNEMENT DU MODÈLE IDPS")
    print("="*70 + "\n")
    
    # Créer le répertoire de rapports
    os.makedirs(config.REPORT_DIR, exist_ok=True)
    
    # 1. Initialiser le modèle
    print("1. Initialisation du modèle ML...")
    ml_model = MLModel()
    print("   ✓ Modèle initialisé\n")
    
    # 2. Générer le dataset
    print(f"2. Génération du dataset ({config.TRAINING_DATASET_SIZE} échantillons)...")
    X, y = ml_model.prepare_dataset(size=config.TRAINING_DATASET_SIZE)
    print(f"   ✓ Dataset généré: {X.shape[0]} échantillons, {X.shape[1]} features")
    print(f"   ✓ Classes: {list(config.ATTACK_CLASSES.values())}\n")
    
    # Afficher la distribution des classes
    plot_class_distribution(
        y,
        config.ATTACK_CLASSES,
        os.path.join(config.REPORT_DIR, 'class_distribution.png')
    )
    
    # 3. Split train/test
    print(f"3. Division train/test ({config.TRAIN_TEST_SPLIT:.0%}/{1-config.TRAIN_TEST_SPLIT:.0%})...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=1-config.TRAIN_TEST_SPLIT,
        random_state=42,
        stratify=y
    )
    print(f"   ✓ Train: {len(X_train)} échantillons")
    print(f"   ✓ Test: {len(X_test)} échantillons\n")
    
    # 4. Entraîner le modèle
    print("4. Entraînement du modèle RandomForest...")
    print("   (Cela peut prendre quelques secondes...)")
    accuracy_cv = ml_model.train_model(X_train, y_train, n_estimators=100, max_depth=20)
    print(f"   ✓ Entraînement terminé")
    print(f"   ✓ Accuracy (Cross-Validation): {accuracy_cv:.2%}\n")
    
    # 5. Évaluer sur le test set
    print("5. Évaluation sur le test set...")
    results = ml_model.evaluate_model(X_test, y_test)
    print(f"   ✓ Accuracy (Test): {results['accuracy']:.2%}\n")
    
    # 6. Afficher le rapport de classification
    print_classification_report(results['classification_report'])
    
    # 7. Afficher la matrice de confusion
    print("6. Génération de la matrice de confusion...")
    cm = np.array(results['confusion_matrix'])
    plot_confusion_matrix(
        cm,
        list(config.ATTACK_CLASSES.values()),
        os.path.join(config.REPORT_DIR, 'confusion_matrix.png')
    )
    
    # 8. Afficher l'importance des features
    print("\n7. Analyse de l'importance des features...")
    plot_feature_importance(
        results['feature_importance'],
        os.path.join(config.REPORT_DIR, 'feature_importance.png')
    )
    
    print("\n8. Top 5 features les plus importantes:")
    sorted_features = sorted(
        results['feature_importance'].items(),
        key=lambda x: x[1],
        reverse=True
    )
    for i, (feature, importance) in enumerate(sorted_features[:5], 1):
        print(f"   {i}. {feature:<30} {importance:.4f}")
    
    # 9. Sauvegarder le modèle
    print(f"\n9. Sauvegarde du modèle...")
    if ml_model.save_model():
        print(f"   ✓ Modèle sauvegardé: {config.MODEL_PATH}")
    else:
        print(f"   ✗ Erreur lors de la sauvegarde")
    
    # 10. Test de prédiction
    print("\n10. Test de prédiction sur des exemples...")
    
    test_cases = [
        {
            'name': 'Trafic Normal',
            'features': {
                'packets_per_second': 10,
                'unique_ports_accessed': 2,
                'syn_count': 5,
                'ack_count': 8,
                'fin_count': 1,
                'rst_count': 0,
                'avg_packet_size': 800,
                'protocol_tcp': 1,
                'protocol_udp': 0,
                'protocol_arp': 0,
            }
        },
        {
            'name': 'SYN Flood',
            'features': {
                'packets_per_second': 300,
                'unique_ports_accessed': 1,
                'syn_count': 300,
                'ack_count': 2,
                'fin_count': 0,
                'rst_count': 0,
                'avg_packet_size': 60,
                'protocol_tcp': 1,
                'protocol_udp': 0,
                'protocol_arp': 0,
            }
        },
        {
            'name': 'Port Scan',
            'features': {
                'packets_per_second': 50,
                'unique_ports_accessed': 50,
                'syn_count': 50,
                'ack_count': 5,
                'fin_count': 2,
                'rst_count': 30,
                'avg_packet_size': 60,
                'protocol_tcp': 1,
                'protocol_udp': 0,
                'protocol_arp': 0,
            }
        },
    ]
    
    for test_case in test_cases:
        prediction, confidence = ml_model.predict_attack(test_case['features'])
        print(f"   • {test_case['name']:<15} → Prédiction: {prediction:<15} (Confiance: {confidence:.2%})")
    
    # Résumé final
    print("\n" + "="*70)
    print(" "*20 + "ENTRAÎNEMENT TERMINÉ")
    print("="*70)
    print(f"\n✓ Modèle entraîné et sauvegardé avec succès")
    print(f"✓ Accuracy: {results['accuracy']:.2%}")
    print(f"✓ Fichiers générés dans: {config.REPORT_DIR}")
    print(f"✓ Modèle sauvegardé: {config.MODEL_PATH}")
    print("\nVous pouvez maintenant utiliser ce modèle dans l'IDPS principal.\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n✗ Entraînement interrompu par l'utilisateur")
    except Exception as e:
        print(f"\n✗ Erreur lors de l'entraînement: {e}")
        import traceback
        traceback.print_exc()
