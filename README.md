# Système de Contrôle d'Accès RFID Sécurisé (IoT)

Ce projet implémente un prototype de système de contrôle d'accès intelligent et sécurisé basé sur un microcontrôleur ESP32. Il combine une vérification locale rapide par badge RFID et une architecture de remontée d'alertes à distance via le protocole MQTT sécurisé (MQTTS/TLS).

---

## 🎯 Contexte & Objectifs

L'objectif principal est de concevoir un mécanisme de verrouillage physique respectant les bonnes pratiques de la sécurité de l'information :

1. **Confidentialité des Identifiants (Zero-Knowledge local)** : Les identifiants uniques (UID) des badges RFID ne sont jamais stockés en clair dans le firmware du microcontrôleur. Ils sont transformés à l'aide d'un algorithme de hachage fort cryptographique combiné à un sel unique.
2. **Résilience Réseau** : Le système fonctionne de manière autonome pour les accès autorisés (aucune dépendance au cloud pour ouvrir la porte), réduisant la surface d'attaque en cas de déni de service réseau (DoS).
3. **Journalisation et Alertes Réseau Sécurisées** : Toute tentative d'intrusion ou anomalie physique est immédiatement transmise chiffrée via TLS à un broker MQTT distant.

---

## 🛠️ Architecture du Système

Le cycle de décision du système est basé sur deux vecteurs de vérification :

```mermaid
graph TD
    A[Carte Scannée] --> B{Hash SHA-256}
    B --> C{Comparaison Liste Blanche}
    
    C -->|Match| D[ACCÈS AUTORISÉ]
    D --> F[LCD: Welcome User]
    D --> G[Servo: Déverrouillage]
    D --> H[Pas de log MQTT]
    
    C -->|No Match| E[ACCÈS REFUSÉ]
    E --> I[LCD: Access Denied]
    E --> J[Buzzer: Alerte sonore]
    E --> K[MQTT: Alerte access/denied]
    
    style D fill:#2e8b57,stroke:#fff,color:#fff
    style E fill:#b22222,stroke:#fff,color:#fff
```

### Logique Spécifique "Anti-Sabotage"
Le système intègre un capteur de position sur la porte (simulé par un bouton poussoir) :
* **Cas normal** : Si la porte s'ouvre dans les 5 secondes suivant une lecture de badge valide, l'accès est considéré comme légitime.
* **Cas anormal (Porte forcée)** : Si la porte s'ouvre sans validation préalable par badge, le système détecte une effraction physique, déclenche une alarme locale stridente et publie une alerte critique immédiate sur le topic `door/forced`.

---

## 🔌 Composants et Câblage

### Liste du Matériel (Matériel Virtuel Wokwi)
* **ESP32 DevKit C v4** : Cœur du système (Wi-Fi + Cryptographie matérielle accélérée).
* **MFRC522** : Lecteur RFID (liaison SPI).
* **LCD 1602 (avec module I2C)** : Écran d'affichage pour l'interface utilisateur.
* **Servo-moteur** : Simule le pêne ou la gâche électrique de la serrure.
* **Buzzer piézoélectrique** : Indicateur sonore d'accès ou de sabotage.
* **Bouton Poussoir** : Simule le capteur de contact de porte.

### Schéma de Câblage

| Composant | Broche Composant | Broche ESP32 | Description |
| :--- | :--- | :--- | :--- |
| **Lecteur RFID** | 3.3V | 3V3 | Alimentation logique |
| | GND | GND | Masse |
| | RST | Pin 4 | Reset |
| | SDA (SS) | Pin 5 | SPI Slave Select |
| | SCK | Pin 18 | SPI Clock |
| | MOSI | Pin 23 | SPI Master Out |
| | MISO | Pin 19 | SPI Master In |
| **Écran LCD** | VCC | 5V | Alimentation puissance |
| | GND | GND | Masse |
| | SDA | Pin 21 | I2C Data |
| | SCL | Pin 22 | I2C Clock |
| **Buzzer** | Électrode 1 | Pin 27 | Signal PWM |
| | Électrode 2 | GND | Masse |
| **Servo-moteur**| V+ | 5V | Alimentation moteur |
| | GND | GND | Masse |
| | PWM | Pin 13 | Signal de contrôle |
| **Bouton Porte** | Broche Gauche | Pin 14 | Capteur d'ouverture (Pull-up) |
| | Broche Droite | GND | Masse |

---

## 🔒 Sécurité du Firmware

### Durcissement Cryptographique contre le Vol de Données
Si un attaquant extrait physiquement le firmware de l'ESP32, il n'y trouvera pas la liste des codes de badges valides. À la place, il trouvera des empreintes SHA-256 calculées ainsi :

$$Hash = SHA-256(HASH\_SALT \parallel UID)$$

L'utilisation du sel (`HASH_SALT`) défini dans `secrets.h` immunise le système contre les attaques par dictionnaire et par tables arc-en-ciel (Rainbow Tables).

### Payload des Alertes MQTT
Les messages transmis au centre de surveillance sont formatés en JSON. Exemple d'alerte lors de la présentation d'un badge inconnu :

```json
{
  "uid_hash": "2f42a1387d8a...",
  "ts": 142,
  "reason": "unknown_card"
}
```

---

## 🚀 Instructions d'Exécution

### 1. Clonage et Organisation des Fichiers
Assurez-vous que votre espace de travail contient les fichiers suivants dans le même dossier :
* `sketch.ino` (Code source principal)
* `secrets.h` (Configurations Wi-Fi, MQTT et Clés)
* `diagram.json` (Configuration matérielle pour le simulateur Wokwi)
* `libraries.txt` (Dépendances de bibliothèques)

### 2. Configuration des Identifiants (`secrets.h`)
Ouvrez le fichier `secrets.h` et modifiez les paramètres selon votre infrastructure :
1. **Sel Personnel** : Modifiez la valeur de `HASH_SALT` par une chaîne complexe propre à votre installation.
2. **Broker MQTT** : Par défaut, le projet est configuré pour se connecter à une instance sécurisée HiveMQ Cloud via le port TLS `8883`. Remplissez vos identifiants `MQTT_USER` et `MQTT_PASS`.

### 3. Simulation sur Wokwi
1. Rendez-vous sur Wokwi.
2. Importez le projet à l'aide des fichiers fournis.
3. Lancez la simulation.

### 4. Gestion des Badges (Liste Blanche)

Le système propose deux façons d'interagir avec le lecteur RFID : utiliser les badges de test existants ou configurer vos propres identifiants uniques.

#### Option A : Utilisation des badges pré-configurés (Mode Démo)
Pour tester immédiatement le comportement du système sans modifier le code, vous pouvez utiliser les trois profils fictifs déjà injectés dans la liste blanche du firmware (`kAllowed[]`) :

* **Alice** (Badge Bleu) — UID : `01:02:03:04`
* **Bob** (Badge Vert) — UID : `11:22:33:44`
* **Carol** (Badge Rouge) — UID : `AA:BB:CC:DD`

Dans l'interface Wokwi, cliquez sur le lecteur RFID, choisissez l'une de ces cartes et approchez-la. Le système validera l'accès instantanément.

#### Option B : Enregistrement et configuration de nouveaux identifiants
Pour déployer le système avec de nouvelles cartes physiques ou virtuelles :

1. Passez votre nouveau badge devant le lecteur RFID MFRC522.
2. Ouvrez le **Moniteur Série** de votre environnement de simulation ou de l'IDE Arduino. Le terminal va intercepter l'UID brut et générer automatiquement son empreinte sécurisée :  
   `[rfid] uid=XXXXXXXX  hash=ac00397ae27975629a3579df26b28ce24fd78e4365a6a3bd7e40d80cf3b6c2a6`
3. Copiez la longue valeur hexadécimale située après `hash=`.
4. Ouvrez le fichier `sketch.ino`, repérez la structure `kAllowed[]` et ajoutez votre nouvelle ligne en associant le hash copié à un nom d'utilisateur :
```cpp
static const AllowedCard kAllowed[] = {
  {"votre_hash_sha256_copie_ici", "Nouvel_Utilisateur"},
  // ...
};
```
5. Redémarrez la simulation ou recompilez le code sur l'ESP32. Votre nouvelle carte est maintenant enregistrée de manière permanente et sécurisée dans la base locale.