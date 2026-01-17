#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <ArduinoJson.h>
#include "FS.h"
#include "SPIFFS.h"

/* =========================================================
    CONFIG
   ========================================================= */
const char* WIFI_SSID = "Reliance Jio.net";
const char* WIFI_PASS = "Code@2026";
// CRITICAL FIX: Use underscore (report_sos) not dash (report-sos)
const char* SOS_URL   = "https://resq-server.onrender.com/api/incidents/report_sos/";

// SSL Root Certificate for render.com (DigiCert Global Root CA)
const char* rootCACertificate = \
"-----BEGIN CERTIFICATE-----\n" \
"MIIDrzCCApegAwIBAgIQCDvgVpBCRrGhdWrJWZHHSjANBgkqhkiG9w0BAQUFADBh\n" \
"MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3\n" \
"d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBD\n" \
"QTAeFw0wNjExMTAwMDAwMDBaFw0zMTExMTAwMDAwMDBaMGExCzAJBgNVBAYTAlVT\n" \
"MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j\n" \
"b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IENBMIIBIjANBgkqhkiG\n" \
"9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4jvhEXLeqKTTo1eqUKKPC3eQyaKl7hLOllsB\n" \
"CSDMAZOnTjC3U/dDxGkAV53ijSLdhwZAAIEJzs4bg7/fzTtxRuLWZscFs3YnFo97\n" \
"nh6Vfe63SKMI2tavegw5BmV/Sl0fvBf4q77uKNd0f3p4mVmFaG5cIzJLv07A6Fpt\n" \
"43C/dxC//AH2hdmoRBBYMql1GNXRor5H4idq9Joz+EkIYIvUX7Q6hL+hqkpMfT7P\n" \
"T19sdl6gSzeRntwi5m3OFBqOasv+zbMUZBfHWymeMr/y7vrTC0LUq7dBMtoM1O/4\n" \
"gdW7jVg/tRvoSSiicNoxBN33shbyTApOB6jtSj1etX+jkMOvJwIDAQABo2MwYTAO\n" \
"BgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUA95QNVbR\n" \
"TLtm8KPiGxvDl7I90VUwHwYDVR0jBBgwFoAUA95QNVbRTLtm8KPiGxvDl7I90VUw\n" \
"DQYJKoZIhvcNAQEFBQADggEBAMucN6pIExIK+t1EnE9SsPTfrgT1eXkIoyQY/Esr\n" \
"hMAtudXH/vTBH1jLuG2cenTnmCmrEbXjcKChzUyImZOMkXDiqw8cvpOp/2PV5Adg\n" \
"06O/nVsJ8dWO41P0jmP6P6fbtGbfYmbW0W5BjfIttep3Sp+dWOIrWcBAI+0tKIJF\n" \
"PnlUkiaY4IBIqDfv8NZ5YBberOgOzW6sRBc4L0na4UU+Krk2U886UAb3LujEV0ls\n" \
"YSEY1QSteDwsOoBrp+uvFRTp2InBuThs4pFsiv9kuXclVzDAGySj4dzp30d8tbQk\n" \
"CAUw7C29C79Fv1C5qfPrmAESrciIxpg0X40KPMbp1ZWVbd4=\n" \
"-----END CERTIFICATE-----\n";


// BLE GATT Server Configuration - SINGLE MODE
#define DEVICE_NAME "RESQ_SOS_GATEWAY"
#define SOS_SERVICE_UUID "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
#define SOS_CHAR_UUID    "beb5483e-36e1-4688-b7f5-ea07361b26a8"

// Pin Configuration
#define STATUS_LED_PIN 2
#define WIFI_LED_PIN 4

// Timing
unsigned long lastSyncAttempt = 0;
unsigned long lastWiFiLog = 0;
unsigned long lastBLELog = 0;
const unsigned long SYNC_INTERVAL = 10000; // 10 seconds
const unsigned long WIFI_LOG_INTERVAL = 30000; // 30 seconds - reduced logging
const unsigned long BLE_LOG_INTERVAL = 30000; // 30 seconds - reduced logging

BLECharacteristic* sosCharacteristic;
BLEServer* pServer = nullptr;
bool deviceConnected = false;
int sosReceivedCount = 0;

/* =========================================================
    LOGGING HELPERS
   ========================================================= */
void logHeader(String title) {
    Serial.println("\n========================================");
    Serial.println("  " + title);
    Serial.println("========================================");
}

void logInfo(String msg) {
    Serial.println("[INFO] " + msg);
}

void logSuccess(String msg) {
    Serial.println("[OK] " + msg);
}

void logError(String msg) {
    Serial.println("[ERROR] " + msg);
}

void logWarn(String msg) {
    Serial.println("[WARN] " + msg);
}

void logDebug(String msg) {
    Serial.println("[DEBUG] " + msg);
}

/* =========================================================
    BASE64 DECODER
   ========================================================= */
static const String base64_chars = 
             "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
             "abcdefghijklmnopqrstuvwxyz"
             "0123456789+/";

String manual_base64_decode(String encoded_string) {
  int in_len = encoded_string.length();
  int i = 0;
  int j = 0;
  int in_ = 0;
  unsigned char char_array_4[4], char_array_3[3];
  String ret = "";

  while (in_len-- && ( encoded_string[in_] != '=') && (isalnum(encoded_string[in_]) || (encoded_string[in_] == '+') || (encoded_string[in_] == '/'))) {
    char_array_4[i++] = encoded_string[in_]; in_++;
    if (i ==4) {
      for (i = 0; i <4; i++)
        char_array_4[i] = base64_chars.indexOf(char_array_4[i]);

      char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
      char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
      char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

      for (i = 0; (i < 3); i++)
        ret += (char)char_array_3[i];
      i = 0;
    }
  }

  if (i) {
    for (j = i; j <4; j++)
      char_array_4[j] = 0;

    for (j = 0; j <4; j++)
      char_array_4[j] = base64_chars.indexOf(char_array_4[j]);

    char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
    char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
    char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

    for (j = 0; (j < i - 1); j++) ret += (char)char_array_3[j];
  }

  return ret;
}

/* =========================================================
    STORAGE (SPIFFS)
   ========================================================= */
void saveSOSToStorage(String jsonStr) {
    logInfo("Saving SOS to SPIFFS...");
    String filename = "/sos_" + String(millis()) + ".json";
    
    File file = SPIFFS.open(filename, FILE_WRITE);
    if (!file) {
        logError("Failed to open SPIFFS for writing");
        return;
    }
    
    file.print(jsonStr);
    file.close();
    
    logSuccess("SOS cached: " + filename);
    logDebug("Content: " + jsonStr);
    
    // Count cached files
    File root = SPIFFS.open("/");
    File f = root.openNextFile();
    int count = 0;
    while (f) {
        if (String(f.name()).startsWith("sos_")) count++;
        f = root.openNextFile();
    }
    logInfo("Total cached files: " + String(count));
}

/* =========================================================
    BACKEND SYNC
   ========================================================= */
void forwardStoredSOS() {
    if (WiFi.status() != WL_CONNECTED) {
        return; // Silent skip if offline
    }

    // Check available heap before attempting sync
    uint32_t freeHeap = ESP.getFreeHeap();
    if (freeHeap < 30000) { // Increased threshold - need at least 30KB
        logWarn("Low memory: " + String(freeHeap) + " bytes - skipping sync");
        return;
    }

    File root = SPIFFS.open("/");
    File file = root.openNextFile();

    // Process ONLY 1 file per sync attempt
    while (file) {
        String fileName = String(file.name());
        if (fileName.startsWith("sos_")) {
            logInfo("Processing: " + fileName);
            
            String fileContent = "";
            while (file.available()) { 
                fileContent += (char)file.read(); 
            }
            file.close(); 

            StaticJsonDocument<512> doc;
            DeserializationError error = deserializeJson(doc, fileContent);
            
            if (error) {
                logError("Corrupt file, deleting: " + fileName);
                SPIFFS.remove("/" + fileName);
                return;
            }

            // CRITICAL: Check heap RIGHT before allocation (not earlier!)
            freeHeap = ESP.getFreeHeap();
            logDebug("Free heap: " + String(freeHeap) + " bytes");
            
            // Emergency abort if memory too low
            if (freeHeap < 25000) {
                logError("ABORT: Insufficient memory (" + String(freeHeap) + " bytes)");
                logWarn("Need at least 25KB for SSL - retry later");
                return;
            }

            // Create SSL client with minimal overhead
            WiFiClientSecure *client = new WiFiClientSecure;
            if(!client) {
                logError("Cannot allocate SSL client - OOM");
                return;
            }
            
            // Check heap again after allocation
            freeHeap = ESP.getFreeHeap();
            if (freeHeap < 10000) {
                logError("Critical: Only " + String(freeHeap) + " bytes left - aborting");
                delete client;
                return;
            }
            
            client->setInsecure();
            HTTPClient http;
            
            logInfo("Forwarding SOS...");
            
            if (http.begin(*client, SOS_URL)) {
                String tokenHeader = "Token " + doc["token"].as<String>();
                http.addHeader("Authorization", tokenHeader);
                http.addHeader("Content-Type", "application/json");

                String bID = doc["beacon_id"].as<String>();
                String desc = doc["description"].as<String>();
                String body = "{\"beacon_id\":\"" + bID + "\",\"description\":\"" + desc + "\"}";

                int httpCode = http.POST(body);
                
                if (httpCode > 0) {
                    logInfo("Response: " + String(httpCode));
                    
                    if (httpCode == 201 || httpCode == 200) {
                        logSuccess("SOS forwarded! Deleting: " + fileName);
                        SPIFFS.remove("/" + fileName);
                    } else if (httpCode == 400) {
                        // Bad request - corrupted data, delete it
                        logError("HTTP 400 - Bad data, deleting: " + fileName);
                        SPIFFS.remove("/" + fileName);
                    } else {
                        logError("HTTP " + String(httpCode) + " - retry later");
                    }
                } else {
                    logError("Connection failed: " + http.errorToString(httpCode));
                }
                
                http.end();
            }
            
            delete client;
            client = nullptr;
            
            // Force cleanup with longer delay
            delay(200);
            
            return; // Exit after 1 file
        }
        file = root.openNextFile();
    }
}

/* =========================================================
    BLE SERVER CALLBACKS
   ========================================================= */
class ServerCallbacks : public BLEServerCallbacks {
    void onConnect(BLEServer* pServer) {
        deviceConnected = true;
        logHeader("BLE CLIENT CONNECTED");
        logSuccess("Device connected to GATT server");
    }

    void onDisconnect(BLEServer* pServer) {
        deviceConnected = false;
        logHeader("BLE CLIENT DISCONNECTED");
        logWarn("Device disconnected");
        
        logInfo("Restarting advertising...");
        BLEDevice::startAdvertising();
        logSuccess("Advertising restarted");
    }
};

/* =========================================================
    BLE CHARACTERISTIC CALLBACKS
   ========================================================= */
class SOSCallbacks : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic* pCharacteristic) override {
        std::string rawData = pCharacteristic->getValue();
        
        if (rawData.length() > 0) {
            sosReceivedCount++;
            logInfo("SOS #" + String(sosReceivedCount) + " received (" + String(rawData.length()) + " bytes)");
            
            // Validate data length
            if (rawData.length() > 300) {
                logError("Data too large - discarding");
                pCharacteristic->setValue("");
                return;
            }
            
            String rawString = String(rawData.c_str());
            
            // Decode if needed
            String decoded;
            if (rawString.startsWith("{")) {
                decoded = rawString;
            } else {
                decoded = manual_base64_decode(rawString);
            }
            
            if (decoded.length() == 0) {
                logError("Decode failed");
                pCharacteristic->setValue("");
                return;
            }
            
            // Check for corruption (multiple JSON objects)
            int jsonCount = 0;
            for (int i = 0; i < decoded.length(); i++) {
                if (decoded[i] == '{') jsonCount++;
            }
            
            if (jsonCount > 1) {
                logWarn("Corrupted data - extracting first JSON");
                
                int firstBrace = decoded.indexOf('{');
                int braceCount = 0;
                int endPos = -1;
                for (int i = firstBrace; i < decoded.length(); i++) {
                    if (decoded[i] == '{') braceCount++;
                    if (decoded[i] == '}') braceCount--;
                    if (braceCount == 0) {
                        endPos = i;
                        break;
                    }
                }
                
                if (endPos > 0) {
                    decoded = decoded.substring(firstBrace, endPos + 1);
                }
            }
            
            logSuccess("Data validated");
            
            // Save and trigger sync
            digitalWrite(STATUS_LED_PIN, HIGH);
            saveSOSToStorage(decoded);
            digitalWrite(STATUS_LED_PIN, LOW);
            
            pCharacteristic->setValue(""); // Clear buffer
            
            // Immediate sync if online
            if (WiFi.status() == WL_CONNECTED) {
                logInfo("Triggering sync");
                delay(200);
                forwardStoredSOS();
            }
        }
    }
};

/* =========================================================
    SETUP - GATT SERVER ONLY
   ========================================================= */
void setup() {
    Serial.begin(115200);
    delay(1000);
    
    logHeader("RESQ SOS GATEWAY - GATT ONLY");
    logInfo("Device name: " + String(DEVICE_NAME));
    
    // Initialize pins
    pinMode(STATUS_LED_PIN, OUTPUT);
    pinMode(WIFI_LED_PIN, OUTPUT);
    digitalWrite(STATUS_LED_PIN, LOW);
    digitalWrite(WIFI_LED_PIN, LOW);
    logSuccess("GPIO initialized");
    
    // Initialize SPIFFS
    logInfo("Mounting SPIFFS...");
    if (!SPIFFS.begin(true)) {
        logError("SPIFFS mount failed!");
        return;
    }
    logSuccess("SPIFFS mounted");
    logInfo("Total: " + String(SPIFFS.totalBytes()) + " bytes");
    logInfo("Used: " + String(SPIFFS.usedBytes()) + " bytes");

    // Start WiFi (non-blocking)
    logInfo("Connecting to WiFi: " + String(WIFI_SSID));
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    
    int attempts = 0;
    while (WiFi.status() != WL_CONNECTED && attempts < 20) {
        delay(500);
        Serial.print(".");
        attempts++;
    }
    Serial.println();
    
    if (WiFi.status() == WL_CONNECTED) {
        logSuccess("WiFi connected!");
        logInfo("IP: " + WiFi.localIP().toString());
        logInfo("Signal: " + String(WiFi.RSSI()) + " dBm");
    } else {
        logWarn("WiFi failed - operating offline");
    }

    // ===== BLE GATT SERVER ONLY (NO iBeacon) =====
    logHeader("BLE GATT SETUP");
    
    logInfo("Initializing BLE...");
    BLEDevice::init(DEVICE_NAME);
    logSuccess("BLE initialized");
    
    logInfo("Creating GATT server...");
    pServer = BLEDevice::createServer();
    pServer->setCallbacks(new ServerCallbacks());
    logSuccess("Server created");
    
    // Create SOS Service
    logInfo("Creating SOS service...");
    logDebug("Service UUID: " + String(SOS_SERVICE_UUID));
    BLEService* service = pServer->createService(SOS_SERVICE_UUID);
    
    // Create SOS Characteristic (write-only)
    logInfo("Creating SOS characteristic...");
    logDebug("Char UUID: " + String(SOS_CHAR_UUID));
    sosCharacteristic = service->createCharacteristic(
        SOS_CHAR_UUID,
        BLECharacteristic::PROPERTY_WRITE
    );
    sosCharacteristic->setCallbacks(new SOSCallbacks());
    logSuccess("Characteristic created (WRITE only)");
    
    // Start service
    service->start();
    logSuccess("Service started");
    
    // Start advertising (GATT only, no iBeacon data)
    logInfo("Starting BLE advertising...");
    BLEAdvertising* advertising = BLEDevice::getAdvertising();
    advertising->addServiceUUID(SOS_SERVICE_UUID);
    advertising->setScanResponse(true);
    advertising->setMinPreferred(0x06);
    advertising->start();
    logSuccess("Advertising started");
    
    logHeader("SYSTEM READY");
    logSuccess("GATT Server Active (NO iBeacon mode)");
    logInfo("Service UUID: " + String(SOS_SERVICE_UUID));
    logInfo("Char UUID: " + String(SOS_CHAR_UUID));
    
    Serial.println("\n----------------------------------------");
    Serial.println("  Monitoring:");
    Serial.println("  - BLE connections");
    Serial.println("  - SOS messages");
    Serial.println("  - WiFi status");
    Serial.println("----------------------------------------\n");
}

/* =========================================================
    LOOP
   ========================================================= */
void loop() {
    unsigned long currentMillis = millis();
    
    // Periodic WiFi logging
    if (currentMillis - lastWiFiLog >= WIFI_LOG_INTERVAL) {
        lastWiFiLog = currentMillis;
        if (WiFi.status() == WL_CONNECTED) {
            logDebug("WiFi: Connected | " + WiFi.localIP().toString() + " | " + String(WiFi.RSSI()) + " dBm");
        } else {
            logWarn("WiFi: Disconnected");
            WiFi.reconnect();
        }
    }
    
    // Periodic BLE logging
    if (currentMillis - lastBLELog >= BLE_LOG_INTERVAL) {
        lastBLELog = currentMillis;
        logDebug("BLE: " + String(deviceConnected ? "CLIENT CONNECTED" : "Advertising"));
        logDebug("SOS count: " + String(sosReceivedCount));
    }
    
    // WiFi Status LED
    if (WiFi.status() == WL_CONNECTED) {
        digitalWrite(WIFI_LED_PIN, HIGH);
        
        // Try to sync stored data
        if (currentMillis - lastSyncAttempt >= SYNC_INTERVAL) {
            lastSyncAttempt = currentMillis;
            forwardStoredSOS();
        }
    } else {
        digitalWrite(WIFI_LED_PIN, LOW);
    }
    
    delay(100);
}