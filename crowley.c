#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <netdb.h>
#include <sys/socket.h>


int main(int argc, char **argv) {
    if (argc != 2) {
	printf("Usage: %s <IPv4 Addres>\n", argv[0]);
	exit(EXIT_FAILURE);
    }

    struct in_addr addr;

    if (inet_pton(AF_INET, argv[1], &addr) != 1) {
	fprintf(stderr, "Invalid IPv4 address\n");
	exit(EXIT_FAILURE);
    }

    int status;
    struct addrinfo hints;
    struct addrinfo *info, *p;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    status = getaddrinfo(argv[1], "80", &hints, &info);

    if (status != 0) {
	printf("getaddrinfo: %s\n", gai_strerror(status));
	exit(EXIT_FAILURE);
    }


}
