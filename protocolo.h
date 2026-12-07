#ifndef PROTOCOLO_H
#define PROTOCOLO_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>

/*
 * Contrato do protocolo de transferência de arquivo sobre TCP:
 *   1. [4 bytes]             Tamanho do arquivo em uint32_t (network byte order)
 *   2. [N bytes]             Conteúdo bruto do arquivo (N > 0)
 *   3. [HASH_HEX_SIZE bytes] Hash SHA-256 em hexadecimal minúsculo + '\0'
 */

#define DEFAULT_PORT 5434
#define HASH_HEX_SIZE 65 /* 64 caracteres hexadecimais + '\0' */

/*
 * Macro auxiliar para depuração de erros de sistema.
 * perror escreve na saída de erro padrão (stderr) a mensagem do código errno
 * precedida pelo prefixo passado pelo parâmetro msg e encerra o processo.
 */
#define handle_error(msg) \
    do { perror(msg); exit(EXIT_FAILURE); } while (0)

/*
 * Converte e valida uma string de porta TCP (1 a 65535).
 * Retorna 0 em sucesso (preenchendo `*porta_out` em host byte order) ou -1 em erro.
 */
static inline int parse_porta(const char *str, uint16_t *porta_out) {
    char *fim = NULL;
    errno = 0;
    long porta = strtol(str, &fim, 10);
    if (errno != 0 || fim == str || *fim != '\0' || porta <= 0 || porta > 65535) {
        return -1;
    }
    *porta_out = (uint16_t)porta;
    return 0;
}

#endif /* PROTOCOLO_H */
