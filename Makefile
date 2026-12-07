all: programaServidor programaCliente

programaCliente: ./cliente/cliente.c protocolo.h
	cc -Wall ./cliente/cliente.c -o programaCliente -lcrypto

programaServidor: ./servidor/servidor.c protocolo.h
	cc -Wall ./servidor/servidor.c -o programaServidor -lcrypto

clean:
	rm -f programaCliente programaServidor

.PHONY: all clean
