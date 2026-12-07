#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <netinet/tcp.h>
#include <sys/sendfile.h>
#include <errno.h>
#include <string.h>
#include "../protocolo.h"

/*
 * Função auxiliar (visível apenas neste arquivo por ser static) para enviar
 * uma quantidade fixa de bytes via write(), tratando escritas parciais e EINTR.
 * Utilizada para enviar o tamanho do arquivo e o hash SHA-256 calculado.
 * Retorna 0 em sucesso ou -1 em erro.
 */
static int escrever_exato(int fd, const void *buffer, size_t tamanho) {
    size_t total_escrito = 0;
    const char *ptr = (const char *)buffer;

    while (total_escrito < tamanho) {
        ssize_t n = write(fd, ptr + total_escrito, tamanho - total_escrito);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        total_escrito += (size_t)n;
    }
    return 0;
}

/*
 * Envia exatamente `tamanho` bytes do arquivo `in_fd` para o socket `out_fd`
 * usando sendfile() (transferência direta no kernel / zero-copy), o que, em
 * conjunto com TCP_CORK, otimiza o envio agrupando dados em menos segmentos TCP.
 * Retorna o total de bytes enviados em sucesso ou -1 em erro.
 */
static ssize_t enviar_arquivo_exato(int out_fd, int in_fd, uint32_t tamanho) {
    off_t offset = 0;
    size_t restante = tamanho;

    while (restante > 0) {
        ssize_t n = sendfile(out_fd, in_fd, &offset, restante);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        restante -= (size_t)n;
    }
    return (ssize_t)offset;
}

/*
 * Calcula o tamanho do arquivo movendo o offset até o fim (SEEK_END) e
 * retornando o cursor para o início (SEEK_SET).
 * Retorna o tamanho em bytes ou -1 em erro.
 */
off_t calcula_tamanho_arquivo(int fd){
    off_t tamanho = lseek(fd,0,SEEK_END);
    if (tamanho == -1) return -1;
    if (lseek(fd,0,SEEK_SET) == -1) return -1;
    return tamanho;
}

/*
 * O cálculo do hash não é o foco principal deste trabalho; esta função utiliza
 * a API EVP da OpenSSL para gerar o digest SHA-256 em hexadecimal (64 chars + '\0')
 * diretamente a partir de `fd`, preservando o offset no início do arquivo.
 * Retorna 0 em sucesso ou -1 em erro.
 */
int calcular_hash_fd(int fd, uint32_t tamanho, char saida_hex[HASH_HEX_SIZE]) {

    if (lseek(fd, 0, SEEK_SET) == -1) return -1;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }

    unsigned char buffer[4096];
    uint32_t restante = tamanho;
    while (restante > 0) {
        size_t pedir = restante < sizeof(buffer) ? restante : sizeof(buffer);
        ssize_t lidos = read(fd, buffer, pedir);
        if (lidos < 0) {
            if (errno == EINTR) continue;
            EVP_MD_CTX_free(ctx);
            return -1;
        }
        if (lidos == 0) {
            EVP_MD_CTX_free(ctx);
            return -1;
        }
        if (EVP_DigestUpdate(ctx, buffer, (size_t)lidos) != 1) {
            EVP_MD_CTX_free(ctx);
            return -1;
        }
        restante -= (uint32_t)lidos;
    }

    if (lseek(fd, 0, SEEK_SET) == -1) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }

    unsigned char hash_bin[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash_bin, &hash_len) != 1 || hash_len * 2 >= HASH_HEX_SIZE) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);

    for (unsigned int i = 0; i < hash_len; i++) {
        sprintf(saida_hex + (i * 2), "%02x", hash_bin[i]);
    }
    saida_hex[hash_len * 2] = '\0';
    return 0;
}

int main(int argc, char *argv[]){

    if(argc != 3 && argc != 4){
        printf("Utilização do programa: %s {endereço de ip} {caminho do arquivo} {porta(opcional)}\n", argv[0]);
        return 1;
    }

    /*
     * O fluxo para abrir um socket no lado do cliente é simples.
     * Abrir o socket -> fazer o connect dele no servidor -> escrever os bytes.
     * A parte mais confusa aqui é a struct utilizada pelas funções de socket para endereçamento.
     *
     * Diretamente do comando man:
     * struct sockaddr_in {
     *     sa_family_t    sin_family; // address family: AF_INET
     *     in_port_t      sin_port;   // port in network byte order
     *     struct in_addr sin_addr;   // internet address
     * };
     * struct in_addr {
     *     uint32_t       s_addr;     // address in network byte order
     * };
     *
     * Para passar os inteiros para "network byte order", utilizamos as funções htons e htonl.
     */

    int socket_fd = socket(AF_INET,SOCK_STREAM,0);

    if(socket_fd == -1){
        printf("Erro ao inicializar socket do cliente\n");
        handle_error("socket");
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;

    uint16_t porta = DEFAULT_PORT;
    if(argc == 4 && parse_porta(argv[3], &porta) == -1){
        fprintf(stderr, "Porta inválida: %s\n", argv[3]);
        close(socket_fd);
        return 1;
    }
    server_addr.sin_port = htons(porta);

    if(inet_aton(argv[1], &server_addr.sin_addr) == 0){
        fprintf(stderr, "Endereço IP do servidor inválido\n");
        close(socket_fd);
        return 1;
    }

    if(connect(socket_fd, (struct sockaddr *) &server_addr, sizeof(server_addr)) == -1){
        printf("Erro ao fazer conexão por parte do cliente\n");
        handle_error("connect");
    }


    int arquivo_fd = open(argv[2],O_RDONLY);
    if(arquivo_fd == -1){
        printf("Erro ao abrir arquivo\n");
        handle_error("open");
    }
    off_t tamanho_bruto = calcula_tamanho_arquivo(arquivo_fd);


    if(tamanho_bruto <= 0 || (uint64_t)tamanho_bruto > UINT32_MAX){
        printf("Tamanho de arquivo inválido (deve ser > 0 e <= %u bytes)\n", UINT32_MAX);
        close(arquivo_fd);
        close(socket_fd);
        return 1;
    }

    uint32_t tamanho_arquivo = (uint32_t)tamanho_bruto;

    /*
     * Para delimitar os dados no fluxo contínuo do TCP, o cliente envia primeiro
     * o tamanho do arquivo que será transmitido em seguida; a integridade é
     * verificada posteriormente pelo hash SHA-256 enviado ao final.
     * O servidor avalia se é possível receber o arquivo e se prepara para guardá-lo no buffer.
     */
    char hash[HASH_HEX_SIZE];
    if(calcular_hash_fd(arquivo_fd,tamanho_arquivo,hash) == -1){
        printf("Erro ao calcular hash do arquivo\n");
        close(arquivo_fd);
        close(socket_fd);
        return 1;
    }

    uint32_t tamanho_rede = htonl(tamanho_arquivo);

    if(escrever_exato(socket_fd,&tamanho_rede,sizeof(tamanho_rede)) == -1){
        printf("Erro ao enviar tamanho do arquivo\n");
        handle_error("write");
    }


    int opt_val = 1;
    if(setsockopt(socket_fd,IPPROTO_TCP,TCP_CORK,&opt_val,sizeof(opt_val)) == -1){
        printf("Erro ao configurar socket\n");
        handle_error("setsockopt");
    }

    ssize_t bytes_sent = enviar_arquivo_exato(socket_fd,arquivo_fd,tamanho_arquivo);
    if(bytes_sent == -1){
        printf("Erro ao mandar arquivo\n");
        handle_error("sendfile");
    }

    printf("\nBytes enviados pelo cliente: %zd\n\n", bytes_sent);

    if(close(arquivo_fd) == -1) handle_error("close");

    if(escrever_exato(socket_fd, hash, HASH_HEX_SIZE) == -1){
        printf("Erro ao enviar hex do arquivo\n");
        handle_error("write");
    }

    /*
     * O TCP_CORK é desativado após o envio do arquivo e do hash para liberar
     * imediatamente quaisquer dados pendentes antes do fechamento do socket.
     */
    opt_val = 0;
    if(setsockopt(socket_fd,IPPROTO_TCP,TCP_CORK,&opt_val,sizeof(opt_val)) == -1){
        printf("Erro ao desativar TCP_CORK no socket\n");
        handle_error("setsockopt");
    }

   if(close(socket_fd) == -1) handle_error("close");

    return 0;
}
