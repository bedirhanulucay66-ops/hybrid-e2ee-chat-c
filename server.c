#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <process.h>

#define PORT 8888
#define MAX_CLIENTS 10
#define BUFFER_SIZE 4096

SOCKET clients[MAX_CLIENTS];
int client_count = 0;
CRITICAL_SECTION cs;

void broadcast_message(const char *msg, int len, SOCKET sender) {
    EnterCriticalSection(&cs);
    int i = 0;
    for (i = 0; i < client_count; i++) {
        if (clients[i] != sender) {
            send(clients[i], msg, len, 0);
        }
    }
    LeaveCriticalSection(&cs);
}

unsigned __stdcall handle_client(void *arg) {
    SOCKET client_sock = *(SOCKET *)arg;
    free(arg);
    char buffer[BUFFER_SIZE];
    int bytes_received;

    while ((bytes_received = recv(client_sock, buffer, BUFFER_SIZE - 1, 0)) > 0) {
        buffer[bytes_received] = '\0';
        printf("[SUNUCU LOG - Iletilen Paket (%d byte)]: %s\n", bytes_received, buffer);
        broadcast_message(buffer, bytes_received, client_sock);
    }

    EnterCriticalSection(&cs);
    int i = 0;
    int j =0;
    for (i = 0; i < client_count; i++) {
        if (clients[i] == client_sock) {
            for (j = i; j < client_count - 1; j++) {
                clients[j] = clients[j + 1];
            }
            client_count--;
            break;
        }
    }
    LeaveCriticalSection(&cs);

    printf("[BILGI] Bir istemci ayrildi. Aktif kullanici: %d\n", client_count);
    closesocket(client_sock);
    return 0;
}

int main() {
    WSADATA wsa;
    SOCKET server_sock, new_sock;
    struct sockaddr_in server_addr, client_addr;
    int addr_len = sizeof(client_addr);

    InitializeCriticalSection(&cs);

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("WSAStartup basarisiz. Hata kodu: %d\n", WSAGetLastError());
        return 1;
    }

    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock == INVALID_SOCKET) {
        printf("Soket olusturulamadi.\n");
        return 1;
    }

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(PORT);

    if (bind(server_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) == SOCKET_ERROR) {
        printf("Bind hatasi. Port kullanimda olabilir.\n");
        return 1;
    }

    listen(server_sock, MAX_CLIENTS);
    printf("=== E2EE SUNUCU BASLATILDI (Port: %d) ===\n", PORT);
    printf("Istemci baglantilari bekleniyor...\n\n");

    while ((new_sock = accept(server_sock, (struct sockaddr *)&client_addr, &addr_len)) != INVALID_SOCKET) {
        EnterCriticalSection(&cs);
        if (client_count < MAX_CLIENTS) {
            clients[client_count++] = new_sock;
            printf("[BAGLANTI] Yeni istemci baglandi! Aktif kullanici: %d\n", client_count);

            SOCKET *client_ptr = (SOCKET *)malloc(sizeof(SOCKET));
            *client_ptr = new_sock;
            _beginthreadex(NULL, 0, handle_client, client_ptr, 0, NULL);
        } else {
            printf("[UYARI] Maksimum kapasite dolu, baglanti reddedildi.\n");
            closesocket(new_sock);
        }
        LeaveCriticalSection(&cs);
    }

    DeleteCriticalSection(&cs);
    closesocket(server_sock);
    WSACleanup();
    return 0;
}
