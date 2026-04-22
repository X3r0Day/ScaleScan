/*
just pings a whole bunch of ips
give it a file with cidr ranges, it expands them all and sends an icmp echo to each one
if something answers back, we log it with the ttl, rtt, and timestamp
writes everything to up.jsonl as json lines

build:
  gcc scanner.c -o scanner -pthread

usage:
  sudo ./scanner <ranges.txt> <timeout_ms> [max_pps]

example:
  sudo ./scanner ranges.txt 2000 5000

the timeout is how long we wait for late replies after we finish sending
pps is packets per second, defaults to 5000 if you dont specify
*/



#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/time.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <pthread.h>

int sock;
uint16_t pid_id;               /* folded pid for icmp id field */
volatile int keep_listening = 1;
FILE *json_fp;

/* rfc 1071 checksum btw */
unsigned short csum(unsigned short *ptr, int nbytes) {
    long sum = 0;
    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }
    if (nbytes == 1) sum += *(unsigned char*)ptr;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (short)~sum;
}

/* listens for replies while we send */
void *receiver(void *arg) {
    char buf[4096];
    struct sockaddr_in raddr;
    socklen_t rlen = sizeof(raddr);
    struct timeval tv;
    uint32_t rx_count = 0;

    while (keep_listening) {
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(sock, &rset);

        tv.tv_sec = 0;
        tv.tv_usec = 100000;   /* 100ms poll rate */

        if (select(sock + 1, &rset, NULL, NULL, &tv) <= 0)
            continue;

        int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&raddr, &rlen);
        if (n <= 0) continue;

        struct iphdr *ip = (struct iphdr *)buf;
        int ip_hlen = ip->ihl * 4;

        if (n < ip_hlen + sizeof(struct icmphdr)) continue;

        struct icmphdr *icp = (struct icmphdr *)(buf + ip_hlen);
        
        /* only our replies */
        if (icp->type == ICMP_ECHOREPLY && icp->un.echo.id == pid_id) {
            /* timestamp right after header */
            struct timespec *sent = (struct timespec *)(buf + ip_hlen + sizeof(struct icmphdr));
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);

            double rtt = (now.tv_sec - sent->tv_sec) * 1000.0 + 
                         (now.tv_nsec - sent->tv_nsec) / 1000000.0;

            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &raddr.sin_addr, ip_str, INET_ADDRSTRLEN);

            /* flush every 100 lines */
            fprintf(json_fp, "{\"ip\":\"%s\",\"ttl\":%d,\"rtt_ms\":%.2f,\"timestamp\":%ld}\n",
                    ip_str, ip->ttl, rtt, time(NULL));

            if (++rx_count % 100 == 0) {
                fflush(json_fp);
            }

            printf("%s up rtt=%.2fms ttl=%d\n", ip_str, rtt, ip->ttl);
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <ranges.txt> <timeout_ms> [max_pps]\n", argv[0]);
        return 1;
    }

    if (getuid() != 0) {
        fprintf(stderr, "root required for raw sockets\n");
        return 1;
    }

    int timeout = atoi(argv[2]);
    long pps = (argc > 3) ? atol(argv[3]) : 5000;
    if (pps <= 0) pps = 5000;

    /* batch sends */
    int batch = 50; 
    int delay_us = (1000000 / pps) * batch;

    sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    /* bump recv buffer */
    int rcvbuf = 2 * 1024 * 1024;
    setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    pid_id = getpid() & 0xFFFF;

    json_fp = fopen("up.jsonl", "a");
    if (!json_fp) {
        perror("fopen up.jsonl");
        return 1;
    }

    pthread_t tid;
    pthread_create(&tid, NULL, receiver, NULL);

    FILE *fd = fopen(argv[1], "r");
    if (!fd) {
        perror("fopen ranges");
        return 1;
    }

    char line[256];
    uint16_t seq = 1;
    uint64_t sent = 0;

    /* icmp hdr + timespec */
    char packet[sizeof(struct icmphdr) + sizeof(struct timespec)];

    while (fgets(line, sizeof(line), fd)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!*line) continue;

        char ip_str[INET_ADDRSTRLEN] = {0};
        int cidr = 32; 

        if (sscanf(line, "%15[^/]/%d", ip_str, &cidr) < 1) continue;

        struct in_addr addr;
        if (inet_pton(AF_INET, ip_str, &addr) <= 0) continue;

        uint32_t host = ntohl(addr.s_addr);
        uint32_t mask = (cidr == 0) ? 0 : (~0U << (32 - cidr));
        uint32_t start = host & mask;
        uint32_t end = start | ~mask;

        uint32_t curr = start;
        while (1) {
            struct sockaddr_in dst = { .sin_family = AF_INET };
            dst.sin_addr.s_addr = htonl(curr);

            memset(packet, 0, sizeof(packet));
            struct icmphdr *icp = (struct icmphdr *)packet;
            struct timespec *ts = (struct timespec *)(packet + sizeof(struct icmphdr));

            icp->type = ICMP_ECHO;
            icp->un.echo.id = pid_id;
            icp->un.echo.sequence = htons(seq++);

            clock_gettime(CLOCK_MONOTONIC, ts);
            icp->checksum = csum((unsigned short *)packet, sizeof(packet));

            /* retry on transient errors */
            while (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr*)&dst, sizeof(dst)) < 0) {
                if (errno == ENOBUFS || errno == EAGAIN) {
                    usleep(1000); 
                } else {
                    break; 
                }
            }

            if (++sent % batch == 0)
                usleep(delay_us);

            if (curr == end) break;
            curr++;
        }
    }
    
    fclose(fd);

    /* wait for late replies */
    usleep(timeout * 1000);

    keep_listening = 0;
    pthread_join(tid, NULL);

    fflush(json_fp);
    fclose(json_fp);
    close(sock);

    return 0;
}