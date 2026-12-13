# 09 — Recomendações Defensivas e Hardening

O principal objetivo de qualquer auditoria educacional de autenticação é traduzir os riscos observados em **controles defensivos concretos** — preventivos, detectivos e corretivos — aplicáveis a sistemas Linux, servidores web e serviços de compartilhamento de arquivos.

---

## 1. Objetivo

Apresentar um plano de endurecimento (*hardening*) em camadas para mitigar tentativas automatizadas de força bruta e *password spraying* nos protocolos estudados (**FTP**, **HTTP/Aplicações Web** e **SMB/Samba**), além de controles de identidade, proteção de rede e monitoramento contínuo.

---

## 2. Ferramentas e Controles Defensivos

- **OpenSSH / SFTP:** substituição segura para FTP em texto claro.
- **Samba 4.x endurecido (`smb.conf`):** exigência de SMBv2/SMBv3, assinatura obrigatória e bloqueio de sessões nulas.
- **Fail2ban e `pam_faillock`:** proteção automática contra rajadas de falhas de autenticação no Linux.
- **Proxy reverso / Servidor Web (Nginx/Apache) e WAF:** *rate limiting*, TLS 1.2/1.3 e proteção de formulários.
- **SIEM / Syslog centralizado (Wazuh, Elastic, Graylog, Splunk):** correlação de eventos para detecção de padrões verticais e horizontais.

---

## 3. Pré-requisitos

1. Realizar backup ou *snapshot* das configurações originais antes de aplicar mudanças de hardening em servidores.
2. Validar alterações de política de bloqueio e firewall em janela controlada para evitar bloqueio acidental de administradores legítimos.

---

## 4. Procedimento de Hardening em Camadas

### Camada 1 — Protocolo FTP → Migração para SFTP
1. Desativar daemons FTP em texto claro (`vsftpd`, `proftpd`) sempre que não houver dependência legada estrita.
2. Migrar transferências de arquivos para **SFTP sobre OpenSSH**, habilitando autenticação por chaves assimétricas (`Ed25519`) e desabilitando login por senha e acesso direto como `root`.
3. Quando o uso de FTPS for inevitável, exigir TLS explícito em controle e dados, desabilitar acesso anônimo e aplicar atraso em falhas (`delay_failed_login`).

### Camada 2 — Aplicações Web (Lições do DVWA)
1. **Isolamento de ambientes de treino:** manter DVWA e laboratórios exclusivamente em redes virtuais *Host-Only*.
2. **Proteção de endpoints de login em produção:**
   - Exigir **HTTPS (TLS 1.2/1.3)** com HSTS;
   - Configurar cookies de sessão com `HttpOnly`, `Secure` e `SameSite=Lax` (ou `Strict`);
   - Implementar **tokens anti-CSRF** renovados por sessão/requisição;
   - Aplicar **atraso progressivo (*exponential backoff*)** e **bloqueio temporário** após falhas consecutivas;
   - Integrar **MFA (TOTP, FIDO2/WebAuthn)** e evitar mensagens que revelem se o usuário existe (*user enumeration*).
3. **Rate Limiting na borda:** limitar taxa de requisições por IP na rota de autenticação via Nginx (`limit_req_zone`), Apache ou WAF.

### Camada 3 — Protocolo SMB / Samba
1. Desabilitar definitivamente o **SMBv1** (`server min protocol = SMB2_10` ou `SMB3`).
2. Habilitar assinatura SMB obrigatória (`server signing = mandatory`) e criptografia quando suportada pelos clientes (`smb encrypt = required`).
3. Desabilitar sessões nulas (`restrict anonymous = 2`) e eliminar mapeamento silencioso para *guest* (`map to guest = Never`).
4. Restringir portas `139/tcp` e `445/tcp` no firewall (`ufw`/`nftables`) apenas às sub-redes internas autorizadas.

### Camada 4 — Política de Identidade (NIST SP 800-63B)
1. Priorizar **comprimento mínimo robusto** (frases-senha de 12–16+ caracteres) em vez de regras artificiais de rotação frequente.
2. Bloquear senhas conhecidas em vazamentos públicos e padrões triviais/sazonais (*banned password lists*), mitigando diretamente *password spraying*.
3. Adotar **MFA** resistente a phishing para contas privilegiadas e acessos remotos.

### Camada 5 — Detecção e Resposta (Blue Team)
1. Centralizar logs de `/var/log/auth.log`, `/var/log/vsftpd.log`, `/var/log/samba/log.smbd` e `/var/log/apache2/access.log`.
2. Configurar **Fail2ban** para banimento temporário automático de origens abusivas.
3. Implementar regras de correlação no SIEM para detectar **ambos** os padrões:
   - **Vertical (Força Bruta):** ≥ 10 falhas para o mesmo usuário em 5 minutos;
   - **Horizontal (Password Spraying):** ≥ 5 usuários distintos com falha a partir do mesmo IP em 10 minutos.

---

## 5. Comandos e Configurações Defensivas Documentadas

> [!NOTE]
> Trechos de referência para estudo de hardening em servidores Linux (aplicar sempre após backup/snapshot e validação em ambiente de homologação).

### 5.1 Exemplo de Endurecimento do Samba (`/etc/samba/smb.conf`)

```ini
[global]
   # Exigir no mínimo SMBv2.10 ou SMBv3 (bloqueia SMBv1)
   server min protocol = SMB2_10
   client min protocol = SMB2_10

   # Exigir assinatura de pacotes SMB
   server signing = mandatory

   # Bloquear enumeração anônima e falsos acessos guest
   restrict anonymous = 2
   map to guest = Never

   # Habilitar auditoria detalhada de autenticação
   log level = 1 auth_audit:3
   max log size = 5000
```

### 5.2 Exemplo de Endurecimento do `vsftpd` (caso FTPS seja obrigatório)

```ini
# /etc/vsftpd.conf (trecho defensivo)
anonymous_enable=NO
local_enable=YES
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
ssl_tlsv1=YES
ssl_sslv2=NO
ssl_sslv3=NO
delay_failed_login=5
max_per_ip=4
max_clients=30
xferlog_enable=YES
log_ftp_protocol=YES
```

### 5.3 Exemplo de *Jail* do Fail2ban (`/etc/fail2ban/jail.local`)

```ini
[sshd]
enabled = true
maxretry = 5
findtime = 10m
bantime = 1h

[vsftpd]
enabled = true
maxretry = 5
findtime = 10m
bantime = 1h
```

### 5.4 Exemplo de *Rate Limiting* em Proxy Reverso Nginx para Rotas de Login

```nginx
# Limitar a 5 requisições por minuto por IP em endpoints de autenticação
limit_req_zone $binary_remote_addr zone=login_limit:10m rate=5r/m;

server {
    location = /login {
        limit_req zone=login_limit burst=3 nodelay;
        limit_req_status 429;
        proxy_pass http://app_backend;
    }
}
```

---

## 6. Explicação dos Parâmetros Defensivos

| Diretiva / Parâmetro | Efeito de Segurança |
| :--- | :--- |
| `server min protocol = SMB2_10` | Elimina SMBv1, removendo superfície legada explorável e obsoleta. |
| `restrict anonymous = 2` | Bloqueia consultas anônimas via `IPC$`, dificultando enumeração de contas por ferramentas como `enum4linux`. |
| `map to guest = Never` | Impede que credenciais inexistentes recebam sessão *guest* silenciosa. |
| `delay_failed_login=5` | Introduz atraso de 5 segundos por falha no FTP, degradando drasticamente a velocidade de tentativas automatizadas. |
| `maxretry = 5` / `bantime = 1h` | Bloqueia automaticamente no firewall o IP que acumular 5 falhas em 10 minutos. |
| `limit_req ... rate=5r/m` | Retorna `HTTP 429 Too Many Requests` quando uma origem excede 5 requisições por minuto na página de login. |

---

## 7. Resultado Observado (Impacto Esperado das Mitigações)

- Ao aplicar `restrict anonymous = 2` e `SMB2_10`, a enumeração não autenticada de contas via `enum4linux` deixa de expor a lista de usuários locais.
- Ao habilitar atraso progressivo, `Fail2ban` ou *rate limiting* (`HTTP 429`), ferramentas multithread como o Medusa sofrem bloqueio rápido da origem, elevando o custo temporal de tentativas para níveis impraticáveis.
- Com tokens anti-CSRF e MFA, mesmo credenciais comprometidas ou formulários expostos deixam de permitir acesso automatizado trivial.

---

## 8. Evidências (Checklist de Validação Defensiva)

| Controle | Comando / Verificação Defensiva | Critério de Aprovação |
| :--- | :--- | :--- |
| **SSH / SFTP** | `sshd -T \| grep -E "passwordauthentication\|permitrootlogin"` | `passwordauthentication no` e `permitrootlogin no` |
| **Samba** | `testparm -sv \| grep -E "server min protocol\|restrict anonymous\|map to guest"` | `SMB2_10`+, `restrict anonymous = 2`, `map to guest = Never` |
| **Fail2ban** | `sudo fail2ban-client status` | *Jails* ativos para os serviços expostos |
| **Firewall** | `sudo ufw status verbose` | Somente portas necessárias liberadas para sub-redes autorizadas |

---

## 9. Análise Técnica

Nenhuma defesa isolada resolve todos os vetores:

- **Bloqueio de conta (*lockout*)** sozinho pode gerar risco de negação de serviço (*account lockout DoS*) e não detecta *password spraying*.
- **Rate limiting por IP** sozinho pode ser contornado em ambientes públicos por ataques distribuídos, embora seja muito eficaz contra origens únicas.
- A combinação de **MFA + senhas fortes sem vazamentos + atraso exponencial + rate limiting + correlação SIEM** forma uma defesa em profundidade resiliente tanto a ataques verticais quanto horizontais.

---

## 10. Limitações

- Ambientes legados (como sistemas embarcados ou ERPs antigos) podem exigir fases graduais de migração antes de desativar completamente FTP ou SMBv1 — nesses casos, a **segmentação estrita de rede** (VLAN dedicada + firewall) funciona como controle compensatório temporário.
- Regras de bloqueio agressivas sem lista de permissões (*allowlist*) podem afetar usuários legítimos atrás de um mesmo NAT corporativo.

---

## 11. Resumo de Prioridades de Remediação

1. **Prioridade Crítica:** isolar/desligar aplicações vulneráveis de laboratório (DVWA, Metasploitable 2) de qualquer rede externa; desativar FTP em texto claro e SMBv1 em ambientes produtivos.
2. **Prioridade Alta:** habilitar MFA, bloquear sessões anônimas/guest no SMB, exigir HTTPS e tokens anti-CSRF em formulários web.
3. **Prioridade Média:** implantar Fail2ban, `pam_faillock`, *rate limiting* e correlação SIEM para detecção de *password spraying*.
