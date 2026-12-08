#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <process.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#define SERVER_IP "127.0.0.1"
#define PORT 8888
#define BUFFER_SIZE 8192
#define AES_KEY_LEN 32
#define GCM_IV_LEN 12
#define GCM_TAG_LEN 16

volatile int is_running = 1;
volatile int has_aes_key = 0;

EVP_PKEY *my_rsa_key = NULL;
unsigned char aes_key[AES_KEY_LEN];
CRITICAL_SECTION crypto_cs;

/* Yardimci Fonksiyonlar: Byte Dizisi <-> Hex Donusumu */
size_t i = 0;
void bytes_to_hex(const unsigned char *bytes, size_t len, char *hex_out) {
    for ( i = 0; i < len; i++) {
        sprintf(hex_out + (i * 2), "%02x", bytes[i]);
    }
    hex_out[len * 2] = '\0';
}

size_t hex_to_bytes(const char *hex, unsigned char *bytes_out) {
    size_t len = strlen(hex) / 2;
    size_t i = 0;
    for (i = 0; i < len; i++) {
        unsigned int val;
        sscanf(hex + (i * 2), "%02x", &val);
        bytes_out[i] = (unsigned char)val;
    }
    return len;
}

/* 1. RSA-2048 Anahtar Cifti Uretimi (OpenSSL 3 / 4 Uyumlu) */
EVP_PKEY* generate_rsa_keypair() {
    return EVP_RSA_gen(2048);
}

/* Public Key'i Hex Formatinda Disa Aktar */
void export_pubkey_hex(EVP_PKEY *pkey, char *hex_out) {
    unsigned char *der = NULL;
    int len = i2d_PUBKEY(pkey, &der);
    if (len > 0) {
        bytes_to_hex(der, (size_t)len, hex_out);
        OPENSSL_free(der);
    }
}

/* Gelen Hex Public Key'i Iceri Aktar */
EVP_PKEY* import_pubkey_hex(const char *hex) {
    unsigned char der[2048];
    size_t len = hex_to_bytes(hex, der);
    const unsigned char *p = der;
    return d2i_PUBKEY(NULL, &p, (long)len);
}

/* 2. RSA-OAEP ile AES Anahtarini Sifreleme */
size_t rsa_encrypt_key(EVP_PKEY *peer_pub, const unsigned char *in, size_t in_len, unsigned char *out) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(peer_pub, NULL);
    size_t out_len = 0;
    if (!ctx) return 0;
    if (EVP_PKEY_encrypt_init(ctx) <= 0) return 0;
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) return 0;
    if (EVP_PKEY_encrypt(ctx, NULL, &out_len, in, in_len) <= 0) return 0;
    if (EVP_PKEY_encrypt(ctx, out, &out_len, in, in_len) <= 0) return 0;
    EVP_PKEY_CTX_free(ctx);
    return out_len;
}

/* RSA-OAEP ile Gelen AES Anahtarini Cozme */
size_t rsa_decrypt_key(EVP_PKEY *priv_key, const unsigned char *in, size_t in_len, unsigned char *out) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_key, NULL);
    size_t out_len = 0;
    if (!ctx) return 0;
    if (EVP_PKEY_decrypt_init(ctx) <= 0) return 0;
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0) return 0;
    if (EVP_PKEY_decrypt(ctx, NULL, &out_len, in, in_len) <= 0) return 0;
    if (EVP_PKEY_decrypt(ctx, out, &out_len, in, in_len) <= 0) return 0;
    EVP_PKEY_CTX_free(ctx);
    return out_len;
}

/* 3. AES-256-GCM Sifreleme */
int aes_gcm_encrypt(const unsigned char *plaintext, int pt_len, const unsigned char *key,
                    unsigned char *iv, unsigned char *ciphertext, unsigned char *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ct_len = 0;
    RAND_bytes(iv, GCM_IV_LEN);

    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_IV_LEN, NULL);
    EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv);
    EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, pt_len);
    ct_len = len;
    EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
    ct_len += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, tag);

    EVP_CIPHER_CTX_free(ctx);
    return ct_len;
}

/* AES-256-GCM Cozme ve Butunluk Dogrulama */
int aes_gcm_decrypt(const unsigned char *ciphertext, int ct_len, const unsigned char *tag,
                    const unsigned char *key, const unsigned char *iv, unsigned char *plaintext) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, pt_len = 0, ret;

    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_IV_LEN, NULL);
    EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv);
    EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ct_len);
    pt_len = len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, (void *)tag);

    ret = EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ret > 0) {
        pt_len += len;
        return pt_len;
    }
    return -1; /* Dogrulama basarisiz: Paket degistirilmis veya anahtar yanlis */
}

/* Arka Plan Dinleme ve Protokol Isleyici */
unsigned __stdcall receive_messages(void *arg) {
    SOCKET sock = *(SOCKET *)arg;
    char buffer[BUFFER_SIZE];
    int bytes_received;

    while (is_running && (bytes_received = recv(sock, buffer, BUFFER_SIZE - 1, 0)) > 0) {
        buffer[bytes_received] = '\0';

        /* Durum A: Karsi taraftan RSA Public Key geldi */
        if (strncmp(buffer, "PUBKEY:", 7) == 0) {
            EnterCriticalSection(&crypto_cs);
            if (!has_aes_key) {
                EVP_PKEY *peer_pub = import_pubkey_hex(buffer + 7);
                if (peer_pub) {
                    RAND_bytes(aes_key, AES_KEY_LEN);
                    unsigned char enc_key[512];
                    size_t enc_len = rsa_encrypt_key(peer_pub, aes_key, AES_KEY_LEN, enc_key);

                    if (enc_len > 0) {
                        char hex_enc_key[1024];
                        char key_packet[1100];
                        bytes_to_hex(enc_key, enc_len, hex_enc_key);
                        snprintf(key_packet, sizeof(key_packet), "KEY:%s", hex_enc_key);
                        send(sock, key_packet, (int)strlen(key_packet), 0);
                        has_aes_key = 1;
                        printf("\r[KRIPTO] Karsi tarafin RSA anahtari alindi. AES-256 oturum anahtari uretildi ve gonderildi!\nSen: ");
                        fflush(stdout);
                    }
                    EVP_PKEY_free(peer_pub);
                }
            }
            LeaveCriticalSection(&crypto_cs);
        }
        /* Durum B: Karsi taraftan RSA ile sifrelenmis AES Key geldi */
        else if (strncmp(buffer, "KEY:", 4) == 0) {
            EnterCriticalSection(&crypto_cs);
            unsigned char enc_key[512];
            size_t enc_len = hex_to_bytes(buffer + 4, enc_key);
            unsigned char dec_key[64];
            size_t dec_len = rsa_decrypt_key(my_rsa_key, enc_key, enc_len, dec_key);

            if (dec_len == AES_KEY_LEN) {
                memcpy(aes_key, dec_key, AES_KEY_LEN);
                has_aes_key = 1;
                printf("\r[KRIPTO] Sifreli AES-256 oturum anahtari alindi ve Private Key ile cozuldu! Guvenli hat aktif.\nSen: ");
                fflush(stdout);
            }
            LeaveCriticalSection(&crypto_cs);
        }
        /* Durum C: AES-256-GCM ile sifrelenmis sohbet mesaji geldi */
        else if (strncmp(buffer, "MSG:", 4) == 0) {
            EnterCriticalSection(&crypto_cs);
            if (has_aes_key) {
                char *iv_hex = strtok(buffer + 4, ":");
                char *ct_hex = strtok(NULL, ":");
                char *tag_hex = strtok(NULL, ":");

                if (iv_hex && ct_hex && tag_hex) {
                    unsigned char iv[GCM_IV_LEN];
                    unsigned char tag[GCM_TAG_LEN];
                    unsigned char ciphertext[BUFFER_SIZE];
                    unsigned char plaintext[BUFFER_SIZE];

                    hex_to_bytes(iv_hex, iv);
                    size_t ct_len = hex_to_bytes(ct_hex, ciphertext);
                    hex_to_bytes(tag_hex, tag);

                    int pt_len = aes_gcm_decrypt(ciphertext, (int)ct_len, tag, aes_key, iv, plaintext);
                    if (pt_len >= 0) {
                        plaintext[pt_len] = '\0';
                        printf("\r[E2EE Gelen]: %s\nSen: ", plaintext);
                    } else {
                        printf("\r[GUVENLIK UYARISI] Mesaj butunlugu dogrulanamadi (Tampering tespit edildi)!\nSen: ");
                    }
                    fflush(stdout);
                }
            }
            LeaveCriticalSection(&crypto_cs);
        }
    }

    if (is_running) {
        printf("\n[UYARI] Sunucu baglantisi kesildi.\n");
        is_running = 0;
    }
    return 0;
}

int main() {
    WSADATA wsa;
    SOCKET client_sock;
    struct sockaddr_in server_addr;
    char message[2048];
    char username[32];
    char full_msg[2100];

    InitializeCriticalSection(&crypto_cs);

    printf("[SISTEM] 2048-bit RSA anahtar cifti uretiliyor...\n");
    my_rsa_key = generate_rsa_keypair();
    if (!my_rsa_key) {
        printf("RSA anahtari uretilemedi!\n");
        return 1;
    }
    printf("[SISTEM] RSA anahtarlari hazir.\n\n");

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("WSAStartup basarisiz.\n");
        return 1;
    }

    client_sock = socket(AF_INET, SOCK_STREAM, 0);
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = inet_addr(SERVER_IP);
    server_addr.sin_port = htons(PORT);

    printf("Kullanici adiniz: ");
    fgets(username, sizeof(username), stdin);
    username[strcspn(username, "\n")] = '\0';

    if (connect(client_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        printf("Sunucuya baglanilamadi.\n");
        return 1;
    }

    printf("=== SUNUCUYA BAGLANILDI ===\n");
    _beginthreadex(NULL, 0, receive_messages, &client_sock, 0, NULL);

    /* Baglanir baglanmaz kendi RSA Public Key'imizi gonderiyoruz */
    char my_pub_hex[2048];
    char pub_packet[2100];
    export_pubkey_hex(my_rsa_key, my_pub_hex);
    snprintf(pub_packet, sizeof(pub_packet), "PUBKEY:%s", my_pub_hex);
    send(client_sock, pub_packet, (int)strlen(pub_packet), 0);
    printf("[KRIPTO] RSA Public Key gonderildi. Karsi taraf bekleniyor...\n\n");

    while (is_running) {
        printf("Sen: ");
        fflush(stdout);

        if (fgets(message, sizeof(message), stdin) == NULL) break;
        message[strcspn(message, "\n")] = '\0';

        if (strcmp(message, "exit") == 0) {
            is_running = 0;
            break;
        }

        if (strlen(message) > 0) {
            EnterCriticalSection(&crypto_cs);
            if (!has_aes_key) {
                printf("[UYARI] Henuz guvenli AES oturumu kurulmadi! Ikinci kullanicinin baglanmasini bekleyin.\n");
            } else {
                snprintf(full_msg, sizeof(full_msg), "%s: %s", username, message);

                unsigned char iv[GCM_IV_LEN];
                unsigned char tag[GCM_TAG_LEN];
                unsigned char ciphertext[4096];

                int ct_len = aes_gcm_encrypt((unsigned char *)full_msg, (int)strlen(full_msg),
                                             aes_key, iv, ciphertext, tag);

                char iv_hex[GCM_IV_LEN * 2 + 1];
                char ct_hex[8192];
                char tag_hex[GCM_TAG_LEN * 2 + 1];
                char out_packet[BUFFER_SIZE];

                bytes_to_hex(iv, GCM_IV_LEN, iv_hex);
                bytes_to_hex(ciphertext, (size_t)ct_len, ct_hex);
                bytes_to_hex(tag, GCM_TAG_LEN, tag_hex);

                snprintf(out_packet, sizeof(out_packet), "MSG:%s:%s:%s", iv_hex, ct_hex, tag_hex);
                send(client_sock, out_packet, (int)strlen(out_packet), 0);
            }
            LeaveCriticalSection(&crypto_cs);
        }
    }

    /* Hassas verileri bellekten temizle */
    OPENSSL_cleanse(aes_key, AES_KEY_LEN);
    EVP_PKEY_free(my_rsa_key);
    DeleteCriticalSection(&crypto_cs);
    closesocket(client_sock);
    WSACleanup();
    return 0;
}
