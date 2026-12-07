#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#define LISTEN_BACKLOG 10
#define FILE_BUF_SIZE 102400 // tamanho maximo de arquivo em 100kb
#include <openssl/evp.h>
#include "../protocolo.h"

/*
 * O cálculo do hash não é o foco principal deste trabalho; esta função utiliza
 * EVP_Digest da OpenSSL para gerar o SHA-256 em hexadecimal (64 chars + '\0')
 * a partir de `dados` com `tamanho` bytes.
 * Retorna 0 em sucesso ou -1 em erro.
 */
int calcular_hash_buffer(const void *dados, size_t tamanho, char saida_hex[HASH_HEX_SIZE]) {
    unsigned char hash_bin[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;

    if (EVP_Digest(dados, tamanho, hash_bin, &hash_len, EVP_sha256(), NULL) != 1) {
        return -1;
    }
    if (hash_len * 2 >= HASH_HEX_SIZE) {
        return -1;
    }

    for (unsigned int i = 0; i < hash_len; i++) {
        sprintf(saida_hex + (i * 2), "%02x", hash_bin[i]);
    }
    saida_hex[hash_len * 2] = '\0';
    return 0;
}

/*
 * Função auxiliar (visível apenas neste arquivo por ser static) para ler
 * exatamente `tamanho` bytes de `fd`, repetindo em caso de leituras parciais
 * no fluxo TCP ou interrupção por sinal (EINTR).
 * Retorna o total de bytes lidos (menor que `tamanho` se houver EOF) ou -1 em erro.
 */
static ssize_t ler_exato(int fd, void *buffer, size_t tamanho) {

    size_t total_lido = 0;
    char *ptr = (char *)buffer;

    while (total_lido < tamanho) {
        ssize_t n = read(fd, ptr + total_lido, tamanho - total_lido);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        total_lido += (size_t)n;
    }

    return (ssize_t)total_lido;
}

int main(int argc, char *argv[]){

    if(argc != 2 && argc != 3){
        printf("Utilização do programa: %s {ip do servidor} {porta(opcional)}\n", argv[0]);
        return 1;
    }

    /*
     * O fluxo do socket para o servidor segue uma lógica um pouco mais complexa que a do cliente.
     * Abrimos o socket -> fazemos o bind (atribuímos um endereço e uma porta para o socket) -> deixamos o socket em
     * modo de escuta (listen()) -> aceitamos as conexões via accept().
     * A struct utilizada para endereçamento está descrita em cliente.c.
     */

    int socket_fd = socket(AF_INET, SOCK_STREAM,0);
    if(socket_fd == -1){
        printf("Erro ao inicializar o socket do servidor\n");
        handle_error("socket");
    }

    struct sockaddr_in my_addr,peer_addr;
    memset(&my_addr, 0, sizeof(my_addr));
    memset(&peer_addr, 0, sizeof(peer_addr));

    my_addr.sin_family = AF_INET;

    uint16_t porta = DEFAULT_PORT;
    if(argc == 3 && parse_porta(argv[2], &porta) == -1){
        fprintf(stderr, "Porta inválida: %s\n", argv[2]);
        close(socket_fd);
        return 1;
    }
    my_addr.sin_port = htons(porta);

    if(inet_aton(argv[1], &my_addr.sin_addr) == 0){
        fprintf(stderr, "Endereço IP do servidor inválido\n");
        close(socket_fd);
        return 1;
    }

    int reuse = 1;

    /*
     * A opção SO_REUSEADDR permite que o bind() reutilize o endereço e a porta
     * mesmo quando conexões anteriores encerradas ainda estão no estado TIME_WAIT.
     * Dessa forma, é possível reiniciar o servidor várias vezes em testes sem receber:
     * bind: Address already in use
     */
    if(setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == -1){
        printf("Erro ao configurar SO_REUSEADDR no socket do servidor\n");
        handle_error("setsockopt");
    }

    if(bind(socket_fd, (struct sockaddr *) &my_addr, sizeof(my_addr)) == -1){
        printf("Não foi possível fazer o bind do socket do servidor\n");
        handle_error("bind");
    }

    if(listen(socket_fd, LISTEN_BACKLOG) == -1){
        printf("Não foi possível utilizar a função listen no socket do servidor\n");
        handle_error("listen");
    }

    socklen_t peer_addr_size = sizeof(peer_addr);
    int client_fd = accept(socket_fd, (struct sockaddr *) &peer_addr, &peer_addr_size);

    if(client_fd == -1){
        printf("Não foi possível estabelecer a conexão com o cliente por parte do servidor\n");
        handle_error("accept");
    }

    uint32_t tamanho_arquivo;
    ssize_t tam_read = ler_exato(client_fd,&tamanho_arquivo,sizeof(tamanho_arquivo));
    if(tam_read < 0) handle_error("read");
    if(tam_read != sizeof(tamanho_arquivo)){
        fprintf(stderr, "Tamanho do arquivo incompleto (%zd bytes)\n", tam_read);
        close(client_fd);
        close(socket_fd);
        return 1;
    }

    tamanho_arquivo = ntohl(tamanho_arquivo);
    if(tamanho_arquivo == 0 || tamanho_arquivo > FILE_BUF_SIZE){
        fprintf(stderr, "Tamanho de arquivo inválido para o servidor: %u bytes\n", tamanho_arquivo);
        close(client_fd);
        close(socket_fd);
        return 1;
    }

    char file_buffer[FILE_BUF_SIZE];
    ssize_t bytes_read = ler_exato(client_fd,file_buffer,tamanho_arquivo);
    if(bytes_read < 0) handle_error("read");
    if((size_t)bytes_read != tamanho_arquivo){
        fprintf(stderr, "Arquivo incompleto recebido (%zd de %u bytes)\n", bytes_read, tamanho_arquivo);
        close(client_fd);
        close(socket_fd);
        return 1;
    }

    printf("\nBytes recebidos pelo servidor: ");
    printf("%zd\n\n",bytes_read);

    printf("Conteúdo recebido pelo servidor:\n\n");
    fwrite(file_buffer,1,(size_t)bytes_read,stdout);
    putchar('\n');

    char hash_recebido[HASH_HEX_SIZE];
    ssize_t hash_read = ler_exato(client_fd,hash_recebido,HASH_HEX_SIZE);
    if(hash_read < 0) handle_error("read");
    if(hash_read != HASH_HEX_SIZE){
        fprintf(stderr, "Hash incompleto recebido (%zd de %d bytes)\n", hash_read, HASH_HEX_SIZE);
        close(client_fd);
        close(socket_fd);
        return 1;
    }
    hash_recebido[HASH_HEX_SIZE - 1] = '\0';

    char hash[HASH_HEX_SIZE];
    if(calcular_hash_buffer(file_buffer,tamanho_arquivo,hash) == -1){
        fprintf(stderr, "Erro ao calcular hash no servidor\n");
        close(client_fd);
        close(socket_fd);
        return 1;
    }

    printf("Hash calculado no lado do servidor: %s\n\n",hash);
    printf("Hash recebido do cliente: %s\n\n",hash_recebido);

    int hashes_batem = (strcmp(hash, hash_recebido) == 0);
    if(hashes_batem){
        printf("Integridade verificada: os hashes conferem.\n");
    } else {
        fprintf(stderr, "Erro de integridade: os hashes não conferem.\n");
    }

    if(close(client_fd) == -1) handle_error("close");
    if(close(socket_fd) == -1) handle_error("close");

    return hashes_batem ? 0 : 1;
}
