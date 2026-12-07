# Transferência de Arquivos via TCP com Verificação SHA-256

Projeto acadêmico da disciplina **Redes de Computadores 1** (UFMT) que implementa um cliente e um servidor TCP em C para envio de arquivos com validação de integridade via hash SHA-256 (OpenSSL).

## Estrutura do projeto

- `protocolo.h` — Definições compartilhadas do protocolo (`DEFAULT_PORT`, `HASH_HEX_SIZE`), macro `handle_error` e validação de porta (`parse_porta`).
- `cliente/cliente.c` — Lê o arquivo, calcula o SHA-256, envia o tamanho, o conteúdo com `sendfile()` + `TCP_CORK` e o hash ao servidor.
- `servidor/servidor.c` — Recebe o tamanho, lê exatamente os bytes esperados no fluxo TCP, recalcula o SHA-256 e compara com o hash enviado pelo cliente.
- `Makefile` — Compila `programaServidor` e `programaCliente`.
- `rodar.sh` — Script integrador para compilar e testar cliente e servidor localmente.

## Protocolo de comunicação

Cada transferência segue 3 etapas sequenciais sobre TCP:

1. **Tamanho (`4 bytes`)**: inteiro `uint32_t` em *network byte order* (`htonl`/`ntohl`).
2. **Conteúdo (`N bytes`)**: bytes brutos do arquivo (limite atual de `102400` bytes / 100 KB no buffer do servidor).
3. **Hash (`65 bytes`)**: digest SHA-256 em hexadecimal minúsculo terminado em `'\0'`.

## Pré-requisitos

- Ambiente **Linux** (o cliente utiliza `sendfile()` e `TCP_CORK`)
- `gcc`/`cc` e `make`
- Biblioteca de desenvolvimento da OpenSSL (`-lcrypto`, ex.: `libssl-dev` no Debian/Ubuntu ou `openssl-devel` no Fedora)

## Como compilar

```bash
make
```

Para remover os binários gerados:

```bash
make clean
```

## Como executar

### Execução automatizada (`rodar.sh`)

```bash
./rodar.sh <ip_ou_localhost> <caminho_do_arquivo> [porta_opcional]
```

Exemplos:

```bash
./rodar.sh localhost "cliente/arquivo"
./rodar.sh 127.0.0.1 "cliente/arquivo" 5434
```

*(Quando `localhost` é informado, `rodar.sh` converte automaticamente para `127.0.0.1`.)*

### Execução manual (dois terminais ou máquinas diferentes)

1. Inicie o servidor:
   ```bash
   ./programaServidor <ip_escuta> [porta]
   ```
2. Em seguida, execute o cliente:
   ```bash
   ./programaCliente <ip_servidor> <caminho_do_arquivo> [porta]
   ```

Se a porta não for informada, ambos utilizam `5434` (`DEFAULT_PORT`).
