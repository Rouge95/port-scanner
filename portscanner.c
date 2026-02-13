// This program checks which TCP ports are open on a target host.
// It does this by trying to start a TCP connection to each port in a range.
// If the connection succeeds, the port is open.

#include <arpa/inet.h>  // Needed for input/output (printf, scanf)
#include <ctype.h>      // Needed to create sockets (network endpoints)
#include <errno.h>      // Used for error reporting
#include <netdb.h>      // Used to look up hostnames (like google.com)
#include <stdio.h>      // Needed for string handling (strncpy)
#include <stdlib.h>     // Needed for exit()
#include <string.h>     // Needed for inet_addr and htons
#include <sys/socket.h> // Needed for isdigit()
#include <unistd.h>     // Needed for close()

int main(int argc, char **argv) {

  struct hostent *host; // Will store information about a hostname DNS
  int err, i, sock, start, end;
  char hostname[100];    // Stores the user's input (IP or hostname)
  struct sockaddr_in sa; // Structure that stores target IP + port (socket)

  // Ask the user which host to scan
  printf("Enter hostname or IP:");
  fgets(hostname, sizeof(hostname), stdin);
  // WARNING: gets() is unsafe because it does not limit input size.
  // It can overflow the buffer and cause crashes or security issues.

  printf("\n");

  // Ask the user for the first port number in the range
  printf("Enter start port number: ");
  scanf("%d", &start);

  printf("\n");

  // Ask the user for the last port number in the range
  printf("Enter end port number: ");
  scanf("%d", &end);

  // Clear the memory in the sockaddr_in structure.
  // This prevents leftover garbage values from affecting behavior.
  strncpy((char *)&sa, "", sizeof sa);

  // Specify that we are using IPv4 addresses.
  sa.sin_family = AF_INET;

  // Determine if the user entered an IP address or a hostname.
  if (isdigit(hostname[0])) {
    // If it starts with a number, assume it's an IP address.
    // Convert the text IP (like "192.168.1.1") into binary form.
    sa.sin_addr.s_addr = inet_addr(hostname);
  } else if ((host = gethostbyname(hostname)) != 0) {
    // If it's not numeric, try resolving it as a hostname.
    // Example: "google.com" → actual IP address.
    strncpy((char *)&sa.sin_addr, (char *)host->h_addr,
            sizeof sa.sin_addr); // sin_addr → socket-level, h_addr → DNS-level
  } else {
    // If hostname lookup fails, print an error and exit
    herror(hostname);
    exit(2);
  }

  for (i = start; i <= end; i++) {

    printf("Scanning port %i\n", i);

    // Convert the port number into network byte order.
    // Computers store numbers differently internally.
    // Network protocols require a standard format (big-endian).
    sa.sin_port = htons(i);

    // Create a TCP socket.
    // AF_INET = IPv4
    // SOCK_STREAM = TCP (reliable connection-based protocol)
    sock = socket(AF_INET, SOCK_STREAM, 0);

    // If socket create fails, exit.
    if (sock < 0) {
      exit(1);
    }

    // Attempt to connect to the target host on this port.
    // If the port is open, the TCP handshake will succeed.
    err = connect(sock, (struct sockaddr *)&sa, sizeof sa);

    if (err < 0) {
      // If connect fails, the port is likely closed or filtered.
      // We do nothing and move to the next port.
      fflush(stdout);
    } else {
      // If connect succeeds, the port is open.
      printf("Port %i is open\n", i);
    }

    // Always close the socket after each attempt.
    // This prevents resource exhaustion.
    close(sock);
  }

  fflush(stdout);
  return 0;
}