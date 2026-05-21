/*
 * Mini Projet 6 — Système de contrôle d'accès RFID
 * Plateforme : ESP32 DevKit (Wokwi)
 *
 * Flow :
 *   Carte scannée
 *      └─► Hash SHA‑256(SALT || UID)
 *           └─► Comparaison avec liste blanche LOCALE (firmware)
 *                ├─► AUTORISÉ : LCD "Welcome <user>", beep court, gâche s'ouvre 2 s
 *                │              (aucune publication MQTT)
 *                └─► REFUSÉ   : LCD "UNAUTHORIZED", alarme buzzer
 *                               ► PUBLISH MQTT/TLS sur "access/denied"  ◄ ALERTE
 *
 *   Bonus : si la porte s'ouvre sans qu'une carte autorisée n'ait été
 *           scannée dans les 5 dernières secondes, on publie aussi une
 *           alerte "door/forced".
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <SPI.h>
#include <Wire.h>
#include <MFRC522.h>
#include <LiquidCrystal_I2C.h>
#include <ArduinoJson.h>
#include <ESP32Servo.h>
#include "mbedtls/sha256.h"

#include "secrets.h"   // WIFI_SSID, WIFI_PASS, MQTT_HOST, MQTT_PORT, MQTT_USER, MQTT_PASS, HASH_SALT, ROOT_CA

// ---------- Pinout (voir README) ----------
constexpr uint8_t PIN_RFID_SS  = 5;
constexpr uint8_t PIN_RFID_RST = 4;
constexpr uint8_t PIN_BUZZER   = 27;
constexpr uint8_t PIN_SERVO    = 13;
constexpr uint8_t PIN_DOOR     = 14;            // push‑button = capteur de porte
constexpr uint8_t PIN_I2C_SDA  = 21;
constexpr uint8_t PIN_I2C_SCL  = 22;

// ---------- Liste blanche : SHA‑256(SALT || uid_bytes) en hex ----------
struct AllowedCard {
  const char* hashHex;
  const char* user;
};

// Pour générer un hash : scanne d'abord la carte, le firmware imprime
// `hash=...` dans le moniteur série, puis copie cette valeur ici.
static const AllowedCard kAllowed[] = {
  {"ac00397ae27975629a3579df26b28ce24fd78e4365a6a3bd7e40d80cf3b6c2a6", "Alice"}, // Blue   01:02:03:04
  {"2720e6532704963459b049b5d3f182d13a70960a2e61cba09aef74a33e6cbacc", "Bob"},   // Green  11:22:33:44
  {"8b2c5ebc855c49391f28bc45d2229efa9f2e786204eb3e19ac4eeaab5b3626fe", "Carol"}, // Red    AA:BB:CC:DD
};
static constexpr size_t kAllowedCount = sizeof(kAllowed) / sizeof(kAllowed[0]);

// ---------- Globaux ----------
MFRC522 rfid(PIN_RFID_SS, PIN_RFID_RST);
WiFiClientSecure netClient;
PubSubClient mqtt(netClient);
Servo lockServo;
LiquidCrystal_I2C lcd(0x27, 16, 2);

uint32_t lastGrantMs   = 0;     // pour la détection "door/forced"
uint32_t lcdResetAtMs  = 0;     // remettre l'écran en idle à cette date
int      lastDoorState = HIGH;

// ---------- Utilitaires ----------
static void toHex(const uint8_t* in, size_t len, char* out) {
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) {
    out[2 * i]     = kHex[(in[i] >> 4) & 0x0F];
    out[2 * i + 1] = kHex[in[i] & 0x0F];
  }
  out[2 * len] = '\0';
}

static void hashUid(const uint8_t* uid, size_t uidLen, char outHex[65]) {
  uint8_t digest[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const uint8_t*)HASH_SALT, strlen(HASH_SALT));
  mbedtls_sha256_update(&ctx, uid, uidLen);
  mbedtls_sha256_finish(&ctx, digest);
  mbedtls_sha256_free(&ctx);
  toHex(digest, 32, outHex);
}

static const char* lookupUser(const char* hashHex) {
  for (size_t i = 0; i < kAllowedCount; ++i) {
    if (strcmp(kAllowed[i].hashHex, hashHex) == 0) {
      return kAllowed[i].user;
    }
  }
  return nullptr;
}

static void beep(uint16_t freqHz, uint16_t durationMs) {
  // ESP32 Arduino core 3.x : ledcAttach(pin, freq, resolution) remplace
  // l'ancien couple ledcAttachPin + ledcSetup ; ledcWrite/ledcDetach
  // prennent désormais le numéro de broche au lieu d'un numéro de canal.
  ledcAttach(PIN_BUZZER, freqHz, 8);
  ledcWrite(PIN_BUZZER, 128);
  delay(durationMs);
  ledcWrite(PIN_BUZZER, 0);
  ledcDetach(PIN_BUZZER);
}

static void unlockDoor() {
  lockServo.write(90);
  delay(2000);
  lockServo.write(0);
}

// ---------- LCD helpers ----------
static void lcdLine(uint8_t row, const char* text) {
  lcd.setCursor(0, row);
  char buf[17];
  size_t n = strlen(text);
  if (n > 16) n = 16;
  memcpy(buf, text, n);
  for (size_t i = n; i < 16; ++i) buf[i] = ' ';
  buf[16] = '\0';
  lcd.print(buf);
}

static void showIdle() {
  lcdLine(0, "  Scan your card");
  lcdLine(1, "");
}

static void showWelcome(const char* user) {
  lcdLine(0, "    Welcome     ");
  char l2[17] = {0};
  snprintf(l2, sizeof(l2), "      %s", user ? user : "");
  lcdLine(1, l2);
}

static void showUnauthorized() {
  lcdLine(0, "  UNAUTHORIZED  ");
  lcdLine(1, " Access  denied ");
}

// ---------- Wi‑Fi / MQTT ----------
static void connectWiFi() {
  Serial.printf("[wifi] connecting to %s ...\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(250);
    Serial.print('.');
    if (millis() - t0 > 30000) {
      Serial.println("\n[wifi] timeout, restart");
      ESP.restart();
    }
  }
  Serial.printf("\n[wifi] OK ip=%s rssi=%d\n",
                WiFi.localIP().toString().c_str(), WiFi.RSSI());
}

static void connectMqtt() {
  netClient.setCACert(ROOT_CA);
  // Démo rapide sans CA : commente la ligne ci‑dessus et décommente :
  // netClient.setInsecure();

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setKeepAlive(30);
  mqtt.setBufferSize(512);

  while (!mqtt.connected()) {
    String clientId = "esp32-rfid-";
    clientId += String((uint32_t)ESP.getEfuseMac(), HEX);
    Serial.printf("[mqtt] connecting %s:%u as %s ...\n",
                  MQTT_HOST, MQTT_PORT, clientId.c_str());
    bool ok = mqtt.connect(clientId.c_str(), MQTT_USER, MQTT_PASS,
                           "system/lwt", 1, true, "offline");
    if (ok) {
      Serial.println("[mqtt] connected");
      mqtt.publish("system/lwt", "online", true);
    } else {
      Serial.printf("[mqtt] failed rc=%d, retry in 3s\n", mqtt.state());
      delay(3000);
    }
  }
}

static void publishAlert(const char* topic, const JsonDocument& doc) {
  char buf[384];
  size_t n = serializeJson(doc, buf, sizeof(buf));
  bool ok = mqtt.publish(topic, (const uint8_t*)buf, n, false);
  Serial.printf("[mqtt] alert %s (%u bytes) %s\n", topic, (unsigned)n,
                ok ? "OK" : "FAIL");
}

// ---------- Setup / Loop ----------
void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== Mini Projet 6 — RFID Access Control (ESP32) ===");

  pinMode(PIN_DOOR, INPUT_PULLUP);

  Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
  lcd.init();
  lcd.backlight();
  showIdle();

  lockServo.attach(PIN_SERVO, 500, 2400);
  lockServo.write(0);

  SPI.begin();                  // VSPI : SCK=18, MISO=19, MOSI=23
  rfid.PCD_Init();
  delay(50);
  Serial.print("[rfid] firmware: ");
  rfid.PCD_DumpVersionToSerial();

  connectWiFi();
  connectMqtt();
}

static void handleCardRead() {
  if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) return;

  char uidHex[2 * 10 + 1] = {0};
  toHex(rfid.uid.uidByte, rfid.uid.size, uidHex);

  char hashHex[65] = {0};
  hashUid(rfid.uid.uidByte, rfid.uid.size, hashHex);

  Serial.printf("[rfid] uid=%s  hash=%s\n", uidHex, hashHex);

  const char* user = lookupUser(hashHex);

  if (user) {
    // === ACCÈS AUTORISÉ : aucune publication MQTT ===
    showWelcome(user);
    beep(2000, 120);
    lastGrantMs = millis();
    unlockDoor();
    lcdResetAtMs = millis() + 2500;
  } else {
    // === ACCÈS REFUSÉ : ALERTE MQTT/TLS ===
    showUnauthorized();
    StaticJsonDocument<256> doc;
    doc["uid_hash"] = hashHex;
    doc["ts"]       = (uint32_t)(millis() / 1000);
    doc["reason"]   = "unknown_card";
    publishAlert("access/denied", doc);
    beep(400, 200); delay(80); beep(400, 200);
    lcdResetAtMs = millis() + 2500;
  }

  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();
}

static void handleDoorSensor() {
  int s = digitalRead(PIN_DOOR);
  if (s == lastDoorState) return;
  lastDoorState = s;
  if (s == LOW) {                 // porte ouverte
    bool justGranted = (millis() - lastGrantMs) < 5000;
    if (!justGranted) {
      // Porte forcée sans badge récent → seconde alerte
      StaticJsonDocument<128> doc;
      doc["ts"]     = (uint32_t)(millis() / 1000);
      doc["reason"] = "door_forced";
      publishAlert("door/forced", doc);
      showUnauthorized();
      beep(2500, 600);
      lcdResetAtMs = millis() + 2500;
    }
  }
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  if (!mqtt.connected())             connectMqtt();
  mqtt.loop();

  handleCardRead();
  handleDoorSensor();

  if (lcdResetAtMs && millis() >= lcdResetAtMs) {
    lcdResetAtMs = 0;
    showIdle();
  }

  delay(20);
}
