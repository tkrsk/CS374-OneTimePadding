#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h> // waitpid()
#include <signal.h> // Signal handling

#define TEXT_MAX 70000

// Error function used for reporting issues
void error(const char *msg) {
  perror(msg);
  exit(1);
} 

// Set up the address struct for the server socket
void setupAddressStruct(struct sockaddr_in* address, 
                        int portNumber){
 
  // Clear out the address struct
  memset((char*) address, '\0', sizeof(*address)); 

  // The address should be network capable
  address->sin_family = AF_INET;
  // Store the port number
  address->sin_port = htons(portNumber);
  // Allow a client at any address to connect to this server
  address->sin_addr.s_addr = INADDR_ANY;
}

void handle_SIGCHLD(int sig) {
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

void sendAll(int socket, char *buffer) {
  int total = 0;
  int length = strlen(buffer);

  while (total < length) {
    int charsWritten = send(socket, buffer + total, length - total, 0);
    if (charsWritten == -1) {
      error("ERROR writing to socket");
    }

    total += charsWritten;
  }
}

void recvAll(int socket, char *buffer) {
  int total = 0;
  
  memset(buffer, '\0', TEXT_MAX);

  while (total < TEXT_MAX - 1) {
    int readCount = 512;// min(512, TEXT_MAX - 1 - total); Is min not a standard C function...?
    if( TEXT_MAX - 1 - total < 512) {
      readCount = TEXT_MAX - 1 - total;
    }

    int charsRead = recv(socket, buffer + total, readCount, 0); // When doing byte by byte, local testing timeouts happened with plaintext4...
    if (charsRead == -1) {
      error("ERROR reading from socket");
    }
    
    if(charsRead == 0) {
      break;
    }

    for (int i = 0; i < charsRead; i++) {
      if (buffer[total + i] == '\n') {
        buffer[total + i] = '\0'; // Strip newline
        return;
      }
    }
      // if (buffer[total] == '\n') {
      //   buffer[total] = '\0';
      //   break;
      // }

    total += charsRead;
  }
}


void connectionHandler(int connectionSocket) {
  char buffer[TEXT_MAX];
  char plaintext[TEXT_MAX];
  char key[TEXT_MAX];
  char ciphertext[TEXT_MAX];

  memset(buffer, '\0', sizeof(buffer));

  recvAll(connectionSocket, buffer);

  if (strcmp(buffer, "DEC_REQ") != 0) {
    sendAll(connectionSocket, "REJECT\n");
    close(connectionSocket);
    exit(1);
  }
  sendAll(connectionSocket, "ACCEPT\n");

  recvAll(connectionSocket, ciphertext);
  sendAll(connectionSocket, "Acknowledged\n"); // Testing Erik's suggestion from ED Discussion

  recvAll(connectionSocket, key);
  sendAll(connectionSocket, "Acknowledged\n"); // Testing Erik's suggestion from ED Discussion

  ciphertext[strcspn(ciphertext, "\n")] = '\0';
  key[strcspn(key, "\n")] = '\0';

  int textLength = strlen(ciphertext);
  memset(plaintext, '\0', TEXT_MAX);

  for (int i = 0; i < textLength; i++) {
    int cipherValue;
    if (ciphertext[i] == ' ') {
      cipherValue = 26;
    } 
    else {
      cipherValue = ciphertext[i] - 'A';
    }

    int keyValue;
    if (key[i] == ' ') {
      keyValue = 26;
    } 
    else {
      keyValue = key[i] - 'A';
    }

    int textValue = (cipherValue - keyValue + 27) % 27;
    if (textValue == 26) {
      plaintext[i] = ' ';
    } 
    else {
      plaintext[i] = 'A' + textValue;
    }
  }

  strcat(plaintext, "\n");
  sendAll(connectionSocket, plaintext);

  close(connectionSocket);
  exit(0);
}

int main(int argc, char *argv[]){
  int connectionSocket; //, charsRead;
  char buffer[TEXT_MAX];
  struct sockaddr_in serverAddress, clientAddress;
  socklen_t sizeOfClientInfo = sizeof(clientAddress);

  // Check usage & args
  if (argc < 2) { 
    fprintf(stderr,"USAGE: %s port\n", argv[0]); 
    exit(1);
  } 
  
  // Create the socket that will listen for connections
  int listenSocket = socket(AF_INET, SOCK_STREAM, 0);
  if (listenSocket < 0) {
    error("ERROR opening socket");
  }

  int optVal = 1;
  setsockopt(listenSocket, SOL_SOCKET, SO_REUSEADDR, &optVal, sizeof(int));
  
  // Set up the address struct for the server socket
  setupAddressStruct(&serverAddress, atoi(argv[1]));

  // Associate the socket to the port
  if (bind(listenSocket, 
          (struct sockaddr *)&serverAddress, 
          sizeof(serverAddress)) < 0){
    error("ERROR on binding");
  }

  // Start listening for connetions. Allow up to 5 connections to queue up
  listen(listenSocket, 5); 
  
  struct sigaction SIGCHLD_action = {0};
  SIGCHLD_action.sa_handler = handle_SIGCHLD;
  SIGCHLD_action.sa_flags = SA_RESTART;
  sigaction(SIGCHLD, &SIGCHLD_action, NULL);

  // Accept a connection, blocking if one is not available until one connects
  while(1){
    // Accept the connection request which creates a connection socket
    connectionSocket = accept(listenSocket, 
                (struct sockaddr *)&clientAddress, 
                &sizeOfClientInfo); 
    if (connectionSocket < 0){
      fprintf(stderr,"ERROR on accept"); 
      continue;
    }

    pid_t spawnPID = fork();

    switch (spawnPID) {
      case -1:
        error("ERROR on fork");
        break;
      case 0:
        close(listenSocket);
        connectionHandler(connectionSocket);
        break;
      default:
        close(connectionSocket);
        break;
    }
  }
  // Close the listening socket
  close(listenSocket); 
  return 0;
}
