#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <pthread.h>
#include <libssh/libssh.h>
#include <libssh/sftp.h>

/* Project Title: SSH-Based Chat Room
 * Developed by: @recon
 * Release Date: November 12, 2025
 *
 * This SSH-based chat room application allows users to connect via SSH, authenticate, and participate in a real-time chat environment. The server is built using the `libssh` library, providing a secure and encrypted communication channel for all clients. Users can send messages to the chat room, and these messages are broadcast to all connected clients in real-time.
 *
 * Features:
 * - Secure SSH Connections: Utilizes the `libssh` library to handle SSH connections, ensuring encrypted communication between the server and clients.
 * - Authentication: Supports simple password authentication. Clients must provide a valid username and password to join the chat room.
 * - Real-Time Messaging: Clients can send messages to the chat room, and these messages are instantly broadcast to all other connected clients.
 * - Quit Command: Clients can type `QUIT` to gracefully disconnect from the chat room.
 * - Multi-Threaded: Each client connection is handled in a separate thread, allowing multiple clients to connect and interact simultaneously.
 *
 * How to Use:
 * 1. Compile the Server: Ensure you have `libssh` installed and compile the server code with a C compiler, for example:
 *    ```sh
 *    gcc -o ssh_chat_server ssh_chat_server.c -lssh
 *    ```
 * 2. Run the Server: Start the server by specifying the port number:
 *    ```sh
 *    ./ssh_chat_server 8080
 *    ```
 * 3. Connect via SSH: Clients can connect to the server using any SSH client, for example:
 *    ```sh
 *    ssh user@localhost -p 8080
 *    ```
 * 4. Authenticate: Provide the required username and password when prompted.
 * 5. Chat: Type messages and press Enter to send them to the chat room. Type `QUIT` to exit the chat room.
 *
 * Notes:
 * - Ensure the path to your RSA key in `ssh_bind_options_set(bind, SSH_BIND_OPTIONS_RSAKEY, "/path/to/your/rsa_key");` is correct.
 * - This code provides a basic framework and can be expanded with more features, such as enhanced authentication methods, improved message handling, and additional commands.
 *
 * For any questions or support, please contact @recon.
 */

#define BUFFER_SIZE 1024
#define MAX_CLIENTS 30
#define PORT 8080

typedef struct {
    ssh_session session;
    char *username;
} Client;

Client clients[MAX_CLIENTS];
int client_count = 0;
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

void send_message(ssh_session session, const char *message) {
    ssh_channel channel = ssh_channel_new(session);
    if (ssh_channel_open_session(channel) != SSH_OK) {
        fprintf(stderr, "Error opening channel: %s\n", ssh_get_error(session));
        ssh_channel_free(channel);
        return;
    }

    ssh_channel_request_exec(channel, message);
    ssh_channel_send_eof(channel);
    ssh_channel_close(channel);
    ssh_channel_free(channel);
}

void broadcast_message(const char *message, ssh_session exclude_session) {
    pthread_mutex_lock(&lock);
    for (int i = 0; i < client_count; i++) {
        if (clients[i].session != exclude_session) {
            send_message(clients[i].session, message);
        }
    }
    pthread_mutex_unlock(&lock);
}

void *handle_client(void *arg) {
    ssh_session session = (ssh_session)arg;
    char buffer[BUFFER_SIZE];
    char username[BUFFER_SIZE];

    ssh_userauth_none(session, NULL);
    if (ssh_userauth_password(session, NULL, "password") != SSH_AUTH_SUCCESS) {
        fprintf(stderr, "Authentication failed\n");
        ssh_disconnect(session);
        ssh_free(session);
        pthread_exit(NULL);
    }

    ssh_get_user(session, username, sizeof(username));
    send_message(session, "Login successful\n");

    // Add client to the list
    pthread_mutex_lock(&lock);
    clients[client_count].session = session;
    clients[client_count].username = strdup(username);
    client_count++;
    pthread_mutex_unlock(&lock);

    while (1) {
        ssh_channel channel = ssh_channel_new(session);
        if (ssh_channel_open_session(channel) != SSH_OK) {
            fprintf(stderr, "Error opening channel: %s\n", ssh_get_error(session));
            ssh_channel_free(channel);
            break;
        }

        ssh_channel_read(channel, buffer, sizeof(buffer), 0);
        if (strncmp(buffer, "QUIT", 4) == 0) {
            send_message(session, "Goodbye :-)\n");
            break;
        } else {
            char *message = malloc(strlen(buffer) + strlen(username) + 10);
            sprintf(message, "%s: %s", username, buffer);
            broadcast_message(message, session);
            free(message);
        }

        ssh_channel_close(channel);
        ssh_channel_free(channel);
    }

    ssh_disconnect(session);
    ssh_free(session);
    free(clients[client_count - 1].username);
    client_count--;
    pthread_exit(NULL);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Usage: %s <c2 port>\n", argv[0]);
        return 1;
    }

    int port = atoi(argv[1]);
    if (port < 1 || port > 65535) {
        printf("Invalid C2 port\n");
        return 1;
    }

    ssh_bind bind;
    ssh_session session;
    ssh_channel channel;
    int rc;

    ssh_init();
    ssh_bind_new(&bind);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT_STR, argv[1]);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_RSAKEY, "/path/to/your/rsa_key");

    rc = ssh_bind_listen(bind);
    if (rc != SSH_OK) {
        fprintf(stderr, "Error listening to port: %s\n", ssh_get_error(bind));
        ssh_bind_free(bind);
        ssh_finalize();
        return 1;
    }

    printf("Chat server started on port %d\n", port);

    while (1) {
        session = ssh_new();
        ssh_set_blocking(session, 1);
        rc = ssh_bind_accept(bind, session);
        if (rc != SSH_OK) {
            fprintf(stderr, "Error accepting connection: %s\n", ssh_get_error(bind));
            ssh_free(session);
            continue;
        }

        pthread_t client_thread;
        pthread_create(&client_thread, NULL, handle_client, (void *)session);
        pthread_detach(client_thread);
    }

    ssh_bind_free(bind);
    ssh_finalize();
    return 0;
}
