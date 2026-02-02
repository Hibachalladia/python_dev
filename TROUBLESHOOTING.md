# Guide de Dépannage IDPS

## Problème : "Échec du blocage" lors du blocage manuel d'IP

### Causes possibles :

1. **IP dans la whitelist** ✅ RÉSOLU
   - `127.0.0.1` était dans la whitelist par défaut
   - **Solution** : Commenté dans `config.py` ligne 163

2. **Privilèges insuffisants**
   - Le blocage firewall nécessite des droits administrateur
   - **Solution** : Relancer en tant qu'administrateur

3. **Firewall Windows bloqué**
   - Certains antivirus bloquent les modifications du firewall
   - **Solution** : Vérifier les paramètres de sécurité

## Étapes pour tester le blocage :

### 1. Arrêter l'IDPS actuel
- Cliquez sur "⏸ Arrêter la surveillance"
- Fermez la fenêtre

### 2. Relancer en administrateur

**PowerShell en tant qu'administrateur** :
```powershell
cd "c:\Users\chall\OneDrive\Desktop\TEK-UP\ssirTEKUP\python\projet"
python main.py
```

### 3. Démarrer la surveillance
- Cliquez sur "▶ Démarrer la surveillance"

### 4. Tester le blocage manuel

**Option A : Via l'interface**
1. Aller dans l'onglet "IP Bloquées"
2. Cliquer "Bloquer IP manuellement"
3. Entrer : `192.168.1.100` (ou une autre IP de test)
4. Raison : `Test manuel`
5. Durée : `300` (5 minutes)
6. Cliquer "Bloquer"

**Option B : Simuler une attaque**
Dans un autre terminal (administrateur) :
```bash
python test_attacks.py --syn-flood 127.0.0.1
```

### 5. Vérifier le blocage

**Dans l'interface** :
- Onglet "IP Bloquées" : L'IP devrait apparaître
- Onglet "Alertes" : Alerte de blocage

**Dans les logs** :
```bash
type logs\blocked_ips.log
```

**Dans le firewall Windows** :
```powershell
netsh advfirewall firewall show rule name=all | findstr IDPS
```

## Vérification des privilèges

Pour vérifier si vous avez les droits admin :

```powershell
# Tester une commande firewall
netsh advfirewall show allprofiles
```

Si erreur "Accès refusé" → Relancer en administrateur

## Logs utiles pour diagnostic

```bash
# Voir tous les logs
type logs\idps.log

# Voir uniquement les blocages
type logs\blocked_ips.log

# Voir les attaques détectées
type logs\attacks.log
```

## Configuration recommandée pour les tests

Dans `config.py`, ajustez ces valeurs :

```python
# Seuils plus bas pour tests rapides
SYN_FLOOD_THRESHOLD = 50  # Au lieu de 100
PORT_SCAN_THRESHOLD = 10  # Au lieu de 20

# Blocage temporaire court pour tests
DEFAULT_BLOCK_DURATION = 300  # 5 minutes au lieu de 1 heure

# Activer le mode debug
DEBUG_MODE = True
```

## Commandes de test complètes

```bash
# 1. Arrêter l'IDPS actuel (CTRL+C ou bouton Stop)

# 2. Relancer en admin
python main.py

# 3. Dans un autre terminal (admin), lancer une attaque
python test_attacks.py --syn-flood 127.0.0.1

# 4. Observer dans l'interface :
#    - Trafic Réseau : Paquets rouges
#    - Alertes : Messages CRITICAL
#    - IP Bloquées : 127.0.0.1 apparaît
```

## Si le problème persiste

1. **Vérifier les logs d'erreur** :
   ```bash
   type logs\idps.log | findstr ERROR
   ```

2. **Tester le firewall manuellement** :
   ```powershell
   # Bloquer une IP manuellement
   netsh advfirewall firewall add rule name="Test_Block" dir=in action=block remoteip=192.168.1.100
   
   # Vérifier
   netsh advfirewall firewall show rule name="Test_Block"
   
   # Débloquer
   netsh advfirewall firewall delete rule name="Test_Block"
   ```

3. **Désactiver temporairement l'antivirus** (pour tester)

4. **Vérifier que le service Firewall Windows est actif** :
   ```powershell
   Get-Service -Name mpssvc
   ```

## Résumé de la correction

✅ **Problème identifié** : `127.0.0.1` dans la whitelist
✅ **Solution appliquée** : Commenté la ligne dans `config.py`
✅ **Action requise** : Relancer l'IDPS en administrateur

**Maintenant le blocage devrait fonctionner !**
