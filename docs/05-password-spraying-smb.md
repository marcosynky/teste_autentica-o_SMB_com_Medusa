# 05 — Teste controlado de autenticação SMB com Medusa

## 1. Introdução

Este experimento integra o laboratório acadêmico desenvolvido para o desafio da DIO — **Simulando um Ataque de Brute Force de Senhas com Medusa e Kali Linux**.

O cenário utiliza duas máquinas virtuais:

- **Máquina atacante:** Kali Linux, com a ferramenta Medusa instalada.
- **Máquina de destino:** Metasploitable 2, máquina virtual intencionalmente vulnerável, utilizada como alvo de estudo em ambiente isolado.

O objetivo é documentar um teste controlado de autenticação no serviço SMB da máquina Metasploitable 2, registrar as verificações de conectividade e analisar os resultados sem presumir que houve autenticação bem-sucedida.

> **Escopo e autorização:** este procedimento deve ser executado somente contra a VM Metasploitable 2 pertencente ao laboratório, em uma rede virtual isolada e sob controle do responsável pelo ambiente. Não utilize os comandos contra sistemas de terceiros ou redes externas.

## 2. Objetivos

- Utilizar o Kali Linux como máquina de auditoria.
- Utilizar o Medusa para avaliar a autenticação SMB da VM Metasploitable 2.
- Criar e conferir listas de usuários e senhas fictícias.
- Verificar previamente a conectividade entre as máquinas virtuais.
- Confirmar a disponibilidade das portas SMB antes do teste.
- Interpretar corretamente os resultados e eventuais falhas.
- Documentar riscos e medidas defensivas.

## 3. Arquitetura do laboratório

A topologia deste experimento é composta por duas VMs conectadas à rede virtual Host-Only do VirtualBox.

| Máquina virtual | Função | Endereço IP registrado |
|---|---|---|
| Kali Linux | Máquina atacante; executa o Medusa | `192.168.56.105` |
| Metasploitable 2 | Máquina de destino; serviço SMB a ser avaliado | `192.168.56.101` |

**Rede prevista:** `192.168.56.0/24` — confirmar a configuração efetiva no VirtualBox e nas interfaces das duas VMs antes de executar o teste.

O Ubuntu com DVWA (`192.168.56.104`, conforme identificação anterior) não faz parte do alvo deste experimento SMB.

### 3.1. Diagrama simplificado

```text
              Rede virtual Host-Only
                  192.168.56.0/24
                         |
             +-----------+-----------+
             |                       |
     +---------------+       +------------------+
     |   Kali Linux  |       |  Metasploitable 2|
     | Máquina       | ----> | Máquina de       |
     | atacante      | SMB   | destino          |
     | 192.168.56.105|       | 192.168.56.101   |
     | Medusa        |       | Serviço SMB      |
     +---------------+       +------------------+
```

## 4. Ferramentas e tecnologias

| Ferramenta/tecnologia | Finalidade |
|---|---|
| Kali Linux | Sistema operacional da VM atacante |
| Medusa | Ferramenta de auditoria de autenticação |
| Módulo `smbnt` | Testes de autenticação SMB/NTLM, conforme suporte do serviço |
| Metasploitable 2 | VM intencionalmente vulnerável usada como destino |
| VirtualBox | Virtualização das máquinas do laboratório |
| Rede Host-Only | Comunicação isolada entre as VMs |

## 5. Preparação e verificações do ambiente

Antes de qualquer tentativa de autenticação, verificar se as duas VMs estão ligadas à rede Host-Only e se os endereços IP correspondem à topologia documentada.

### 5.1. Verificar o IP no Kali Linux

Executar na VM Kali:

```bash
ip -br addr
```

O endereço esperado, conforme registro atual do laboratório, é `192.168.56.105`.

### 5.2. Verificar o IP no Metasploitable 2

Executar no console da VM Metasploitable 2:

```bash
ip  a
```

O endereço esperado, conforme registro atual, é `192.168.56.101`.

### 5.3. Testar conectividade entre as VMs

Executar no Kali Linux:

```bash
ping -c 4 192.168.56.101
```

**Evidência já observada:** a captura de tela fornecida mostrou quatro pacotes transmitidos, quatro recebidos e 0% de perda. Portanto, a conectividade IP entre Kali Linux e Metasploitable 2 foi confirmada naquele momento.

### 5.4. Verificar as portas SMB no destino

Executar no Kali Linux, somente após confirmar que `192.168.56.101` é a VM Metasploitable 2 do laboratório:

```bash
nmap -Pn -sV -p 139,445 192.168.56.101
```

Esse comando verifica o estado das portas TCP 139 e 445 e tenta identificar os serviços correspondentes.

**Resultado da verificação SMB: PENDENTE DE REGISTRO.** Não considerar as portas abertas até observar a saída real do Nmap.

## 6. Criação da lista de usuários

Na VM Kali Linux, criar o arquivo `smb_users.txt`:

```bash
echo -e "users\nmsfadmin\nservice" > smb_users.txt
```

### Explicação

- `echo`: imprime o texto informado.
- `-e`: interpreta sequências de escape.
- `\n`: insere uma quebra de linha.
- `>`: grava a saída no arquivo, substituindo o conteúdo anterior, caso exista.

### Conteúdo esperado

```text
users
msfadmin
service
```

Conferir o arquivo:

```bash
cat smb_users.txt
```

## 7. Criação da lista de senhas

Na VM Kali Linux, criar o arquivo `senhas_spray.txt` com senhas fictícias mais elaboradas:

```bash
echo -e "Kali#Lab_2026!SMB\nDIO@Seguranca_84#Lab\nSmb_Teste!A7_2026\nRedeLab#Forte_29!" > senhas_spray.txt
```

### Conteúdo esperado

```text
Kali#Lab_2026!SMB
DIO@Seguranca_84#Lab
Smb_Teste!A7_2026
RedeLab#Forte_29!
```

As entradas são exemplos sintéticos que combinam letras maiúsculas e minúsculas, números e caracteres especiais. Foram criadas exclusivamente para este laboratório; não devem ser reutilizadas em contas pessoais ou sistemas reais.

Conferir o arquivo:

```bash
cat senhas_spray.txt
```

## 8. Teste de autenticação SMB com Medusa

O teste deve ser considerado somente depois de:

1. Confirmar que o destino é a VM Metasploitable 2 (`192.168.56.101`).
2. Confirmar que a rede está isolada e autorizada.
3. Confirmar a conectividade entre as VMs.
4. Verificar a disponibilidade do serviço SMB nas portas correspondentes.

Com essas condições atendidas, o comando planejado para o teste é:

```bash
medusa -h 192.168.56.101 -U smb_users.txt -P senhas_spray.txt -M smbnt -t 2 -T 50
```

### 8.1. Parâmetros do comando

| Parâmetro | Significado |
|---|---|
| `-h 192.168.56.101` | Host de destino: VM Metasploitable 2 |
| `-U smb_users.txt` | Arquivo que contém os nomes de usuários |
| `-P senhas_spray.txt` | Arquivo que contém as senhas de laboratório |
| `-M smbnt` | Seleciona o módulo SMB/NTLM do Medusa |
| `-t 2` | Define duas tarefas de autenticação concorrentes por host |
| `-T 50` | Define o limite de hosts processados simultaneamente |

**Nota sobre concorrência:** `-t` controla tarefas por host; `-T` controla o limite de hosts simultâneos. Como este experimento especifica apenas um host, `-T 50` não significa cinquenta tentativas simultâneas contra esse host.

## 9. Classificação metodológica

O nome `senhas_spray.txt` é apenas o nome atribuído ao arquivo. A classificação do método depende de como as credenciais são testadas.

- **Password Spraying:** normalmente testa uma senha, ou um pequeno conjunto de senhas, contra várias contas.
- **Teste de combinações de credenciais:** utiliza várias senhas e vários usuários.

Neste cenário há três usuários e quatro senhas. Portanto, a documentação deve descrever o procedimento como **teste controlado de combinações de credenciais SMB**, e não afirmar que se trata de Password Spraying clássico.

O conjunto contém três usuários e quatro senhas, totalizando até doze combinações possíveis, caso o módulo percorra todas as combinações previstas.

## 10. Registro e análise dos resultados

**Status atual: teste de autenticação pendente.**

A conectividade IP entre as VMs foi observada com sucesso. Entretanto, a disponibilidade das portas SMB e o resultado da autenticação ainda precisam ser registrados a partir das saídas reais.

### 10.1. Ficha de execução

| Informação | Resultado |
|---|---|
| Data e horário | PENDENTE |
| Máquina atacante | Kali Linux |
| IP de origem | `192.168.56.105` — confirmar no momento do teste |
| Máquina de destino | Metasploitable 2 |
| IP de destino | `192.168.56.101` — confirmar no momento do teste |
| Ferramenta | Medusa |
| Módulo | `smbnt` |
| Serviço | SMB |
| Usuários na lista | 3 |
| Senhas na lista | 4 |
| Combinações possíveis | 12 |
| Estado das portas 139/445 | PENDENTE |
| Resultado da autenticação | PENDENTE |
| Erros observados | PENDENTE |

### 10.2. Como interpretar as mensagens

- **Autenticação aceita:** registrar a ocorrência como evidência de credencial aceita pelo serviço de destino. Não divulgar a credencial em relatórios públicos.
- **Autenticação rejeitada:** registrar que a tentativa não foi aceita.
- **Host inacessível ou conexão recusada:** investigar endereço, rede virtual, firewall e disponibilidade do serviço.
- **Porta fechada:** o serviço não está aceitando conexões naquela porta.
- **Erro de módulo ou protocolo:** verificar compatibilidade do módulo e configuração SMB do destino.
- **Possível falso positivo por sessão *guest*/anônima:** servidores Samba configurados com mapeamento para convidado podem aceitar tentativas mesmo com credenciais inválidas. Nenhum achado deve ser tratado como credencial válida sem validação independente, conforme os critérios definidos em [07-resultados-e-evidencias.md](./07-resultados-e-evidencias.md) e [08-falsos-positivos-e-erros.md](./08-falsos-positivos-e-erros.md).

Uma falha de conexão não significa que as senhas estejam incorretas ou que o sistema esteja protegido contra tentativas de autenticação.

### 10.3. Tentativa anterior direcionada ao endereço incorreto para este cenário

Foi realizada uma tentativa anterior contra `192.168.56.104`. Na saída apresentada, o Medusa informou falha ao estabelecer conexão TCP com a porta 139.

Esse endereço estava associado ao Ubuntu/DVWA na configuração registrada do laboratório, e não à VM Metasploitable 2. Por isso, a tentativa anterior deve ser classificada como **falha de conectividade com o destino informado**, e não como resultado de autenticação SMB.

O destino previsto para este experimento com Metasploitable 2 é `192.168.56.101`, sujeito à confirmação do IP atual da VM.

## 11. Evidências

Armazenar as capturas de tela em:

```text
images/evidence/kali/
```

Estrutura sugerida:

```text
images/
└── evidence/
    ├── kali/
    │   ├── 01-ip-kali.png
    │   ├── 02-ping-metasploitable.png
    │   ├── 03-verificacao-portas-smb.png
    │   ├── 04-lista-usuarios.png
    │   ├── 05-lista-senhas.png
    │   └── 06-execucao-medusa.png
    └── metasploitable/
        └── 01-ip-metasploitable.png
```

As imagens devem apresentar resultados reais. Não criar capturas fictícias nem alterar evidências para sugerir sucesso.

Antes de publicar no GitHub, ocultar credenciais, tokens e quaisquer dados sensíveis que eventualmente apareçam nas capturas, seguindo a política de sanitização descrita em [SECURITY.md](../SECURITY.md).

## 12. Riscos de segurança observados no contexto do experimento

O teste permite estudar riscos como:

- Uso de senhas fracas, previsíveis ou reutilizadas.
- Permanência de credenciais padrão.
- Contas desnecessárias ou sem responsável.
- Privilégios excessivos em contas de serviço.
- Exposição de SMB a segmentos de rede não confiáveis.
- Ausência de monitoramento de falhas e sucessos de autenticação.

A confirmação de uma credencial válida deve ser registrada como achado de segurança e tratada de acordo com o escopo autorizado do laboratório.

## 13. Medidas defensivas

### 13.1. Gerenciamento de senhas

Adotar senhas longas, exclusivas e não previsíveis. Evitar credenciais padrão e reutilização de senhas.

### 13.2. Proteção de autenticação

Aplicar controles contra tentativas repetidas, como limitação de tentativas, atrasos progressivos e políticas de bloqueio cuidadosamente configuradas.

### 13.3. Monitoramento

Monitorar eventos de autenticação SMB, observando:

- Sequências de falhas de autenticação.
- Tentativas contra várias contas a partir da mesma origem.
- Padrões incomuns de autenticação.
- Sucessos de autenticação precedidos por diversas falhas.

### 13.4. Gerenciamento de contas

- Desativar contas não utilizadas.
- Remover credenciais padrão.
- Restringir privilégios de contas de serviço.
- Aplicar o princípio do menor privilégio.

### 13.5. Segurança de rede e protocolo

- Restringir o acesso às portas SMB aos sistemas que realmente necessitam dele.
- Utilizar segmentação de rede.
- Não expor SMB diretamente à Internet.
- Manter sistemas atualizados.
- Priorizar versões modernas e seguras do SMB, conforme compatibilidade.
- Desabilitar SMBv1 quando não for necessário.
- Desabilitar acesso anônimo e mapeamento automático de sessões *guest* (`restrict anonymous`, `map to guest`).
- Exigir assinatura SMB (*SMB signing*) e habilitar criptografia em trânsito com SMBv3 sempre que suportado.
- Encaminhar logs de autenticação SMB para um SIEM ou servidor centralizado com alertas de correlação.

Para um guia detalhado de *hardening*, controles compensatórios e regras de detecção, consulte [09-recomendacoes-defensivas.md](./09-recomendacoes-defensivas.md).

## 14. Conclusão

Este experimento utiliza duas máquinas virtuais distintas: Kali Linux como máquina atacante, executando o Medusa, e Metasploitable 2 como máquina de destino, na qual será avaliado o serviço SMB.

A comunicação IP entre as máquinas foi confirmada por meio de `ping`, com quatro pacotes recebidos e nenhuma perda na captura analisada. A verificação das portas SMB e o resultado do teste de autenticação ainda devem ser documentados com base nas respectivas saídas reais.

A conclusão sobre a segurança da autenticação somente poderá ser feita após a confirmação do serviço e a análise do resultado efetivamente observado. Uma falha de conexão não equivale a uma senha rejeitada.

## 15. Referências técnicas

- Medusa — código-fonte e informações do projeto: https://github.com/jmk-foofus/medusa
- Kali Linux — documentação oficial: https://www.kali.org/docs/
- Microsoft — visão geral do protocolo SMB: https://learn.microsoft.com/en-us/windows-server/storage/file-server/file-server-smb-overview
- Rapid7 — Metasploitable 2: https://docs.rapid7.com/metasploit/metasploitable-2/

---

**Projeto:** Laboratório de Segurança da Informação — DIO  
**Experimento:** Teste controlado de autenticação SMB com Medusa  
**Máquina atacante:** Kali Linux  
**Máquina de destino:** Metasploitable 2  
**Rede:** VirtualBox Host-Only — configuração a confirmar  
**Status:** Conectividade IP observada; verificação SMB e autenticação pendentes.
