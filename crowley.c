#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <netdb.h>
#include <sys/socket.h>
#include <getopt.h>


struct ip {
    int family;  
    union {
        struct in_addr  v4;
        struct in6_addr v6;
    };
};

enum method {
    SYN_FLOOD,
    UDP_FLOOD
};

struct options {
    struct ip target;
    enum method method;
    unsigned int port;
    unsigned long rate;
    int f_spoof;
    struct ip reflect;
} typedef options;

static options opts = {0};


void display_options() {
    char target[INET6_ADDRSTRLEN], reflect[INET6_ADDRSTRLEN];
    if (inet_ntop(opts.target.family, opts.target.family == AF_INET ? (void *)&opts.target.v4 : (void *)&opts.target.v6, target, INET6_ADDRSTRLEN) == NULL) {
	perror("Error Printing Options, inet_ntop");
	return;
    }
    if (opts.reflect.family != 0) {
        if (inet_ntop(opts.reflect.family, opts.reflect.family == AF_INET ? (void *)&opts.reflect.v4 : (void *)&opts.reflect.v6, reflect, INET6_ADDRSTRLEN) == NULL) {
	perror("Error Printing Options, inet_ntop");
	return;
    }

    }

    printf("Target: %s\n", target);
    printf("Method: %s\n", opts.method == SYN_FLOOD ? "syn_flood" : "udp_flood");
    printf("Port: %i\n", opts.port);
    printf("Rate: %lu\n", opts.rate);
    printf("Spoofing Enabled: %s\n", opts.f_spoof == 1 ? "true" : "false");
    printf("Reflect IP: %s\n", opts.reflect.family == 0 ? "Not Enabled" : reflect);


}

// args: -t --target [ip (string)] -m --method [string] -p --port [u32] -r --rate [u64] -s --spoof [bool] -R --reflect [ip (string)] 

int main(int argc, char **argv) {

    int c;

    while (1) {
	int option_index = 0;
	static struct option long_options[] = {
	    {"target", required_argument, NULL, 't'},
	    {"method", required_argument, NULL, 'm'},
	    {"port", required_argument, NULL, 'p'},
	    {"rate", required_argument, NULL, 'r'},
	    {"spoof", no_argument, &opts.f_spoof, 1},
	    {"reflect", required_argument, NULL, 'R'},
	    {NULL, 0, NULL, 0}
	};
	c = getopt_long(argc, argv, ":t:m:p:r:R:", long_options, &option_index);
	if (c == -1) {
	    if (opts.target.family == 0 || opts.port == 0) {
		printf("Please supply a target and port");
		exit(EXIT_FAILURE);
	    }
	    break;
	}

	switch (c) {
	    case 't': {
		if (inet_pton(AF_INET, optarg, &opts.target.v4) == 1) {
		    opts.target.family = AF_INET;
		} else if (inet_pton(AF_INET6, optarg, &opts.target.v6) == 1) {
		    opts.target.family = AF_INET6;
		} else {
		    printf("Invalid target IP\n");
		    exit(EXIT_FAILURE);
		}
		break;
	    }
	    case 'm': {
		if (strncmp(optarg, "syn_flood", 9) == 0) {
		    opts.method = SYN_FLOOD;
		} else if (strncmp(optarg, "udp_flood", 9) == 0) {
		    opts.method = UDP_FLOOD;
		} else {
		    printf("Invalid method\n");
		    exit(EXIT_FAILURE);
		}
		break;
	    }
	    case 'p': {
		errno = 0;
		char *end;
		long port = strtol(optarg, &end, 10);
		if (*end != '\0' || end == optarg || errno == ERANGE || port < 1 || port > 65535) {
		    printf("Invalid Port Number");
		    exit(EXIT_FAILURE);
		};
		opts.port = (unsigned int)port;
		break;
	    }
	    case 'r': {
		errno = 0;
		char *end;
		long rate = strtol(optarg, &end, 10);
		if (*end != '\0' || end == optarg || errno == ERANGE || rate < 1) {
		    printf("Invalid Rate");
		    exit(EXIT_FAILURE);
		}
		opts.rate = (unsigned long)rate;
		break;
	    }
	    case 'R': {
		if (inet_pton(AF_INET, optarg, &opts.reflect.v4) == 1) {
		    opts.target.family = AF_INET;
		} else if (inet_pton(AF_INET6, optarg, &opts.reflect.v6) == 1) {
		    opts.target.family = AF_INET6;
		} else {
		    printf("Invalid reflect IP\n");
		    exit(EXIT_FAILURE);
		}
		break;
	    }
	    case '?': {
		printf("Unknown Option: %c\n", optopt);
		break;
	    }
	    case ':': {
		printf("Missing option for argument %c\n", optopt);
		break;
	    }
	    case 0: {
		// flag set
		break;
	    }
	    case 1: {
		printf("regular arg: %s\n", optarg);
		break;
	    }
	    default: {
		printf("?? getopt returned character code %c ??\n", c);
	    }
	};


    }
    
    display_options();


    int status, sockfd;
    struct addrinfo hints;
    struct addrinfo *info, *p;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    status = getaddrinfo("127.0.0.1", "80", &hints, &info);

    if (status != 0) {
	printf("getaddrinfo: %s\n", gai_strerror(status));
	exit(EXIT_FAILURE);
    }

    for (p = info; p != NULL; p = p->ai_next) {
	int sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
	if (sockfd == -1) {
	    perror("socket");
	    continue;
	}

	if (connect(sockfd, p->ai_addr, p->ai_addrlen) == 0) {
	    printf("good socket");
	} else {
	    perror("socket connect");
	    exit(EXIT_FAILURE);
	}
	

    }

    freeaddrinfo(info);

}
