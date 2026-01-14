#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/types.h>  // ssize_t
#include <sys/socket.h> // send(),recv()
#include <netdb.h>      // gethostbyname()

#define TEXT_MAX 70000

/**
* Client code
* 1. Create a socket and connect to the server specified in the command arugments.
* 2. Prompt the user for input and send that input as a message to the server.
* 3. Print the message received from the server and exit the program.
*/

// Error function used for reporting issues
void error(const char *msg) { 
  perror(msg); 
  exit(0); 
} 

// Set up the address struct
void setupAddressStruct(struct sockaddr_in* address, 
                        int portNumber, 
                        char* hostname){
 
  // Clear out the address struct
  memset((char*) address, '\0', sizeof(*address)); 

  // The address should be network capable
  address->sin_family = AF_INET;
  // Store the port number
  address->sin_port = htons(portNumber);

  // Get the DNS entry for this host name
  struct hostent* hostInfo = gethostbyname(hostname); 
  if (hostInfo == NULL) { 
    fprintf(stderr, "CLIENT: ERROR, no such host\n"); 
    exit(0); 
  }
  // Copy the first IP address from the DNS entry to sin_addr.s_addr
  memcpy((char*) &address->sin_addr.s_addr, 
        hostInfo->h_addr_list[0],
        hostInfo->h_length);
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


void validate(char *text) {
  for (size_t i = 0; i < strlen(text); i++) {
    if (text[i] == '\n' || text[i] == '\0') {
      continue;
    }
    if ((text[i] < 'A' || text[i] > 'Z') && text[i] != ' ') {
      fprintf(stderr, "dec_client error: input contains bad characters\n");
      exit(1);
    }
  }
}

int main(int argc, char *argv[]) {
  int socketFD; //, charsWritten, charsRead;
  struct sockaddr_in serverAddress;
  char buffer[TEXT_MAX];
  char ciphertext[TEXT_MAX];
  char key[TEXT_MAX];
  // Check usage & args
  if (argc < 4) { 
    fprintf(stderr,"USAGE: %s ciphertext key port\n", argv[0]); 
    exit(0); 
  } 

  FILE *ciphertextFile = fopen(argv[1], "r");

  if (ciphertextFile == NULL) {
    error("ERROR opening ciphertext file");
  }

  if (fgets(ciphertext, TEXT_MAX - 1, ciphertextFile) == NULL) {
    ciphertext[0] = '\0';
  }

  fclose(ciphertextFile);
  ciphertext[strcspn(ciphertext, "\n")] = '\0';
  FILE *keyFile = fopen(argv[2], "r");

  if (keyFile == NULL) {
    error("ERROR opening key file");
  }

  if (fgets(key, TEXT_MAX - 1, keyFile) == NULL) {
    key[0] = '\0';
  }

  fclose(keyFile);
  key[strcspn(key, "\n")] = '\0';

  if (strlen(key) < strlen(ciphertext)) {
    fprintf(stderr, "Error: key '%s' is too short\n", argv[2]);
    exit(1);
  }

  validate(ciphertext);
  validate(key);

  // Create a socket
  socketFD = socket(AF_INET, SOCK_STREAM, 0); 
  if (socketFD < 0){
    error("CLIENT: ERROR opening socket");
  }

   // Set up the server address struct
  setupAddressStruct(&serverAddress, atoi(argv[3]), "localhost");

  // Connect to server
  if (connect(socketFD, (struct sockaddr*)&serverAddress, sizeof(serverAddress)) < 0){
    fprintf(stderr, "Error: could not contact dec_server on port %s\n", argv[3]);
    exit(2);
  }

  sendAll(socketFD, "DEC_REQ\n");

  // Clear out the buffer array
  memset(buffer, '\0', sizeof(buffer));

  recvAll(socketFD, buffer);

  if (strcmp(buffer, "REJECT") == 0) {
    fprintf(stderr, "Error: connected to enc_server instead of dec_server\n");
    exit(2);
  }

  sendAll(socketFD, ciphertext);
  sendAll(socketFD, "\n");
  recvAll(socketFD, buffer); // Testing Erik's suggestion from ED Discussion

  sendAll(socketFD, key);
  sendAll(socketFD, "\n");
  recvAll(socketFD, buffer); // Testing Erik's suggestion from ED Discussion

  memset(buffer, '\0', sizeof(buffer));

  recvAll(socketFD, buffer);

  printf("%s\n", buffer); // Add newline, recvAll removed it, and CLI looks weird without it.
  // Close the socket
  close(socketFD); 
  return 0;
}