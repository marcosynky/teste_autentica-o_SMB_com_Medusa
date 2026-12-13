# Diretrizes de Wordlists para Laboratório Controlado

Por questões éticas, de segurança e de higiene de repositório, **este projeto não versiona wordlists contendo senhas reais, vazamentos de dados ou credenciais de terceiros**. O arquivo `.gitignore` bloqueia automaticamente arquivos `.txt`, `.lst` e `.dic` dentro deste diretório.

## Boas Práticas no Laboratório

Ao reproduzir os exercícios em seu ambiente virtual isolado (Oracle VirtualBox *Host-Only*), prefira criar **listas sintéticas mínimas** voltadas exclusivamente ao aprendizado do comportamento dos protocolos e do Medusa:

1. **Lista reduzida de usuários de laboratório (`users_lab.txt`):**
   - Construa a lista a partir de contas enumeradas localmente (por exemplo, contas conhecidas do ambiente de laboratório Metasploitable 2 ou contas fictícias criadas para teste no Ubuntu/DVWA).
2. **Lista reduzida de senhas sintéticas (`passwords_lab.txt`):**
   - Utilize entre 5 e 20 entradas fictícias para observar tempos de resposta, logs nos servidores alvo (`vsftpd.log`, `log.smbd`, `access.log`) e mecanismos de bloqueio, evitando sobrecarga desnecessária das VMs.
3. **Verifique o formato de quebra de linha (LF vs CRLF):**
   - Arquivos criados no Windows contêm terminadores `\r\n` (CRLF), o que causa falsos negativos no Medusa porque o caractere `\r` passa a fazer parte da tentativa de senha.
   - Antes de usar uma lista no Kali Linux, valide com `file lista.txt` e normalize com `dos2unix lista.txt` (ou `sed -i 's/\r$//' lista.txt`) se necessário.
4. **Higienização após os testes:**
   - Não copie listas ou credenciais para dentro de `docs/` ou `reports/`.
   - Sempre processe os logs gerados utilizando `scripts/log_analyzer.py`, que sanitiza automaticamente eventuais segredos antes de produzir o resumo.
