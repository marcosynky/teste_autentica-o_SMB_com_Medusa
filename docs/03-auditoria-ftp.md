# 03 — Auditoria de Autenticação FTP (Metasploitable 2)

> [!IMPORTANT]
> O endereço `192.168.56.101` é um **registro histórico** da VM Metasploitable 2 na rede *Host-Only* do Oracle VirtualBox e deve ser confirmado localmente antes de qualquer verificação. Nenhum teste deve ser realizado contra endereços externos.

---

## 1. Objetivo

Analisar o funcionamento do protocolo **FTP (RFC 959)** no serviço `vsftpd` do laboratório Metasploitable 2, compreender como o módulo `ftp` do **Medusa 2.3** avalia respostas de autenticação (`220`, `331`, `230` e `530`), validar de forma independente qualquer achado utilizando um cliente FTP nativo e propor controles de mitigação adequados.

---

## 2. Ferramentas

- **Medusa 2.3** (módulo `ftp`): estudo de verificação automatizada de autenticação em laboratório isolado.
- **Nmap:** confirmação prévia da porta `21/tcp` e banner do daemon FTP.
- **Cliente nativo `ftp` (Linux):** confirmação independente de resultados (regra obrigatória do projeto).
- **Logs do servidor alvo (`/var/log/vsftpd.log` ou `/var/log/auth.log`):** observação do lado defensivo para correlação de alertas.

---

## 3. Pré-requisitos

1. Confirmar que o Metasploitable 2 está ativo exclusivamente na rede *Host-Only* (`192.168.56.0/24`) e validar seu IP atual.
2. Confirmar que a porta `21/tcp` está aberta conforme registrado em [02-reconhecimento-servicos.md](./02-reconhecimento-servicos.md).
3. Preparar no ambiente local (fora do controle de versão) listas sintéticas mínimas de laboratório com quebras de linha no padrão Unix (`LF`), seguindo [wordlists/README.md](../wordlists/README.md).
4. Inspecionar previamente as opções do módulo `ftp` na instalação local do Medusa 2.3.

---

## 4. Procedimento

1. **Verificação do serviço e banner:** confirmar a disponibilidade da porta `21/tcp` e a versão do daemon FTP no host de laboratório.
2. **Inspeção do módulo no Medusa 2.3:** consultar as opções aceitas pelo módulo `ftp` (`medusa -M ftp -q`) e planejar uma configuração de baixo paralelismo (`-t 1` a `-t 4`) para evitar saturação do daemon.
3. **Configuração controlada da auditoria:** estruturar os parâmetros no laboratório combinando alvo confirmado (`-h`), conta/lista sintética (`-u`/`-U`, `-P`), módulo (`-M ftp`), parada no primeiro achado (`-f`) e gravação de log local (`-O logs/raw/medusa_ftp.log`).
4. **Validação independente obrigatória:** caso o log registre algum evento `[SUCCESS]`, **não** declarar a credencial válida imediatamente; realizar verificação independente via cliente `ftp` nativo no laboratório para descartar falsos positivos (ex.: login anônimo aceito pelo servidor).
5. **Observação defensiva no alvo:** inspecionar os registros gerados no servidor Metasploitable 2 para compreender quais rastros a atividade deixa para equipes de monitoramento (Blue Team).
6. **Sanitização e análise offline:** processar o arquivo em `logs/raw/` com `scripts/log_analyzer.py` para gerar um resumo sem credenciais expostas.

---

## 5. Comandos Documentados

> [!NOTE]
> Apenas comandos de verificação de serviço, consulta de documentação de módulo, confirmação independente e inspeção defensiva de logs estão listados abaixo. Para o detalhamento completo de todas as *flags* do Medusa 2.3, consulte [06-referencia-parametros-medusa.md](./06-referencia-parametros-medusa.md).

```bash
# 1. Confirmar disponibilidade e banner do serviço FTP no alvo confirmado do laboratório
nmap -sV -p 21 192.168.56.101

# 2. Consultar opções específicas do módulo FTP no Medusa 2.3
medusa -M ftp -q

# 3. Normalizar quebras de linha da lista sintética local (evita falsos negativos por CRLF)
file wordlists/lista_sintetica_lab.txt

# 4. Validação independente via cliente nativo FTP (executar manualmente no laboratório)
ftp 192.168.56.101

# 5. (No servidor alvo Metasploitable 2 — visão defensiva) Observar registros de autenticação
sudo tail -n 30 /var/log/vsftpd.log
```

### Matriz de Parâmetros Utilizados no Exercício com Medusa 2.3

| Parâmetro | Valor no Cenário Educacional | Papel no Experimento |
| :--- | :--- | :--- |
| `-h` | IP confirmado do Metasploitable 2 (`192.168.56.101` histórico) | Restringe o escopo a um único alvo isolado. |
| `-u` / `-U` | Conta ou lista sintética de laboratório | Define a identidade avaliada na auditoria. |
| `-P` | Lista sintética mínima de laboratório | Avalia respostas do protocolo para entradas distintas. |
| `-M` | `ftp` | Seleciona o módulo de protocolo FTP/FTPS do Medusa 2.3. |
| `-t` | `2` a `4` | Mantém baixa concorrência para evitar quedas de conexão no `vsftpd`. |
| `-f` | *(flag)* | Encerra o teste no primeiro achado potencial, evitando tráfego excessivo. |
| `-O` | `logs/raw/medusa_ftp.log` | Persiste a saída para posterior sanitização e análise offline. |

---

## 6. Explicação dos Parâmetros

- **`nmap -sV -p 21`:** valida especificamente a porta TCP 21 e identifica o banner (`vsftpd`), evitando tentativas contra serviços inesperados.
- **`medusa -M ftp -q`:** exibe opções específicas do módulo `ftp` (como modo passivo/ativo ou ajustes de protocolo suportados na versão 2.3) sem enviar pacotes pela rede.
- **`-t` (controle de *threads*):** o `vsftpd` impõe limites configuráveis como `max_per_ip` e `max_clients`; um número elevado de *threads* gera erros de socket e perda de respostas.
- **`-f` (parada imediata):** essencial em auditorias controladas para limitar o volume de eventos gerados no servidor alvo.
- **`-O <arquivo>`:** garante rastreabilidade da sessão para processamento seguro com `scripts/log_analyzer.py`.
- **`ftp <IP>`:** cliente interativo padrão usado como **evidência independente** para comprovar se uma sessão realmente foi autenticada com a conta esperada (e não como usuário anônimo).

---

## 7. Resultado Observado

No cenário documentado do laboratório (ilustrado no log sintético sanitizado em `logs/examples/medusa_ftp_sample.log`):

- O serviço `vsftpd` responde com banner `220`, solicita credencial via sequência `USER` (`331`) e `PASS`, retornando `530 Login incorrect` para entradas rejeitadas e `230 Login successful` quando uma combinação é aceita.
- Quando múltiplas *threads* excedem a capacidade configurada do daemon, o log do Medusa registra mensagens `[ERROR]` relacionadas a encerramento inesperado de conexão pelo servidor.
- Qualquer linha `[SUCCESS]` gerada pelo Medusa permanece classificada como **pendente de validação independente** até confirmação direta pelo cliente `ftp` nativo.

---

## 8. Evidências

Exemplo sanitizado de saída armazenada para análise (sem exposição de credenciais):

- Arquivo de exemplo completo: [logs/examples/medusa_ftp_sample.log](../logs/examples/medusa_ftp_sample.log)

```text
Medusa v2.3 [http://www.foofus.net] (C) JoMo-Kun / Foofus Networks
ACCOUNT FOUND: [ftp] Host: 192.168.56.101 User: lab_ftp_user Password: [REDACTED] [SUCCESS]
```

Critério obrigatório de registro de evidência independente:

```text
# Verificação manual via cliente nativo (exemplo sanitizado):
Connected to 192.168.56.101.
220 (vsFTPd 2.3.4)
Name (192.168.56.101:kali): lab_ftp_user
331 Please specify the password.
Password: [REDACTED]
230 Login successful.
Remote system type is UNIX.
ftp> pwd
257 "/home/lab_ftp_user"
ftp> quit
```

> **Regra de conformidade:** senhas reais ou de laboratório nunca são publicadas em texto claro nos relatórios — utilize sempre `[REDACTED]`.

---

## 9. Análise Técnica

1. **Transmissão em texto claro:** o FTP clássico (TCP 21 sem TLS) envia comandos `USER` e `PASS` sem criptografia; além da exposição a tentativas automatizadas de autenticação, qualquer observador no mesmo segmento de rede captura credenciais passivamente.
2. **Ausência nativa de proteção contra tentativas repetidas:** na configuração padrão do laboratório, o `vsftpd` não aplica bloqueio progressivo nem *rate limiting* rigoroso por IP, permitindo dezenas de tentativas por segundo antes de qualquer degradação.
3. **Código de resposta e risco de falso positivo:** caso o servidor tenha login anônimo habilitado ou redirecione sessões inválidas de forma incomum, ferramentas automatizadas podem interpretar incorretamente o código `230`; por isso a verificação do diretório (`pwd`) e do contexto de usuário no cliente nativo é indispensável.

---

## 10. Limitações

- **Sensibilidade à concorrência:** aumentar excessivamente `-t` produz erros de conexão (`Connection reset by peer`), causando falsos negativos.
- **Dependência de codificação da wordlist:** caracteres `\r` (CRLF) ou espaços à direita nas linhas da lista fazem todas as tentativas retornarem `530`.
- **Variabilidade de políticas:** em servidores FTP modernos integrados ao PAM (`pam_faillock`) ou protegidos por `Fail2ban`, o IP de origem é bloqueado após poucas falhas, interrompendo a auditoria.

---

## 11. Recomendações Defensivas

1. **Desativar FTP em texto claro e migrar para SFTP:** substituir FTP por **SFTP sobre OpenSSH**, priorizando autenticação por **chaves assimétricas** (`PasswordAuthentication no`, `PermitRootLogin no`).
2. **Caso FTP/FTPS seja estritamente obrigatório:**
   - Forçar TLS explícito (`ssl_enable=YES`, `force_local_logins_ssl=YES`, `force_local_data_ssl=YES`);
   - Desabilitar acesso anônimo (`anonymous_enable=NO`);
   - Aplicar limites de conexão e atraso em falhas (`max_clients`, `max_per_ip`, `delay_failed_login=5`).
3. **Bloqueio automatizado por origem:** implantar **Fail2ban** monitorando `/var/log/vsftpd.log` com política de banimento temporário após poucas falhas consecutivas (ex.: `maxretry = 5`, `findtime = 10m`, `bantime = 1h`).
4. **Monitoramento e alertas:** encaminhar logs de autenticação para SIEM/syslog centralizado, alertando sobre rajadas de respostas `530 Login incorrect` originadas do mesmo endereço IP.
