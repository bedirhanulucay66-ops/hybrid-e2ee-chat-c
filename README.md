\# Hybrid E2EE Chat System in C (RSA-2048 + AES-256-GCM)



A lightweight, multi-threaded, end-to-end encrypted (E2EE) TCP client-server messaging application written in pure C using \*\*Windows Sockets 2 (Winsock2)\*\* and \*\*OpenSSL EVP API\*\*. 



The server operates strictly as a \*\*Zero-Knowledge Relay\*\*, forwarding encrypted hexadecimal frames without having access to session keys or plaintext payloads.



\---



\## Architecture \& Cryptographic Protocol



The system implements a hybrid cryptographic handshake combining asymmetric key exchange with authenticated symmetric encryption:



1\. \*\*Key Generation:\*\* Each client generates an ephemeral \*\*2048-bit RSA\*\* key pair (`EVP\_RSA\_gen`) locally in memory upon startup. Private keys never leave the client.

2\. \*\*Public Key Announcement (`PUBKEY`):\*\* Upon TCP connection, clients serialize their public keys into DER format, hex-encode them, and broadcast `PUBKEY:<hex>` through the relay server.

3\. \*\*Session Key Exchange (`KEY`):\*\* Upon receiving a peer's public key, the initiating client generates a cryptographically secure 256-bit symmetric key via `RAND\_bytes`, encrypts it using \*\*RSA-OAEP (`RSA\_PKCS1\_OAEP\_PADDING`)\*\*, and transmits `KEY:<encrypted\_hex>`.

4\. \*\*Authenticated Messaging (`MSG`):\*\* Every message is encrypted using \*\*AES-256-GCM\*\* with a unique, freshly generated 96-bit (12-byte) Initialization Vector (`IV`) and a 128-bit (16-byte) authentication tag (`Tag`):

&#x20;  ```text

&#x20;  MSG:<12\_byte\_IV\_hex>:<Ciphertext\_hex>:<16\_byte\_AuthTag\_hex>



\[Client A]                      \[Zero-Knowledge Server]                      \[Client B]

&#x20;   |                                      |                                      |

&#x20;   |--- 1. PUBKEY:<RSA\_Pub\_A> ----------->|--- 1. PUBKEY:<RSA\_Pub\_A> ----------->|

&#x20;   |<-- 2. PUBKEY:<RSA\_Pub\_B> ------------|<-- 2. PUBKEY:<RSA\_Pub\_B> ------------|

&#x20;   |                                      |                                      |

(Generates 256-bit                         |                                      |

&#x20;AES Session Key)                          |                                      |

&#x20;   |--- 3. KEY:<RSA\_OAEP(AES\_Key)> ------>|--- 3. KEY:<RSA\_OAEP(AES\_Key)> ------>|

&#x20;   |                                      |                             (Decrypts AES Key

&#x20;   |                                      |                              with Private Key)

&#x20;   |                                      |                                      |

&#x20;   |=== 4. MSG:<IV>:<Ciphertext>:<Tag> ==>|=== 4. MSG:<IV>:<Ciphertext>:<Tag> ==>|



CC\_E2EE\_Chat/

├── ChatServer/

│   └── main.c              # Multi-threaded Winsock2 TCP relay server

├── ChatClient/

│   └── main.c              # E2EE client (Winsock2 + OpenSSL EVP)

├── docs/

│   └── demo\_screenshot.png # Side-by-side proof (Client A, Server, Client B)

└── README.md



gcc ChatServer/main.c -o ChatServer.exe -lws2\_32



gcc ChatClient/main.c -o ChatClient.exe -I"C:/OpenSSL-Win64/include" -L"C:/OpenSSL-Win64/bin" -lws2\_32 -lcrypto-4-x64



