# ProcessAnalyser

**Descubra o que está deixando o seu Windows lento: qual processo, qual arquivo e por quê.**

O Gerenciador de Tarefas mostra que o disco C: está em 100%. O ProcessAnalyser mostra **quem** está causando isso:

![ProcessAnalyser mostrando o disco C: 92% ocupado, com o processo e o arquivo responsáveis](Assets/screenshot.png)

*Exemplo com uma carga de teste: o disco C: está 92% ocupado, e o app aponta o processo `powershell` e o arquivo `arquivo-de-teste.bin` como causa.*

## Download

1. Baixe o [ProcessAnalyser.exe](publish/ProcessAnalyser.exe) (na página do arquivo, clique em **Download raw file**).
2. Execute. Não é preciso instalar nada, nem o .NET.
3. Clique em **Reiniciar como administrador** para ver os arquivos e o tráfego de cada processo.

**Requisitos:** Windows 10 ou 11 de 64 bits.

O executável não tem assinatura digital, então o SmartScreen pode exibir um aviso ao abri-lo. Se preferir, [compile a partir do código](#compilar).

## O que ele faz

| Recurso | O que mostra por processo |
|---|---|
| **CPU** | Uso, núcleos ocupados e os serviços dentro de cada `svchost` |
| **Memória** | RAM, memória privada e quanto cresceu no período |
| **Disco** | Arquivos acessados, leitura, gravação e % do tempo de disco |
| **GPU** | Uso, memória de vídeo e mecanismo (3D, vídeo, cópia) |
| **Rede** | Endereços remotos, dados recebidos e enviados |

- **Diagnóstico em texto:** aponta a causa provável e sinais como falta de RAM, disco lento, possível vazamento de memória ou programa preso em um núcleo.
- **O que é este processo:** explica em português o que o processo faz, por que pode estar pesado e se é seguro finalizá-lo.
- **Alerta de disfarce:** avisa quando um programa usa o nome de um componente do Windows, mas está fora da pasta do sistema.
- **Processos agrupados:** soma os processos do mesmo programa, com opção de expandir e ordenar.
- **Hardware:** modelo dos componentes, temperatura de discos e GPUs e alertas de saúde dos discos.
- **Pausar:** congela a tela para investigar um pico.
- **Copiar relatório:** gera um texto pronto para colar em um chamado.

### Com e sem administrador

| | Sem administrador | Com administrador |
|---|:---:|:---:|
| CPU, memória e GPU por processo | ✅ | ✅ |
| Uso total de disco e rede | ✅ | ✅ |
| Modelos e temperaturas | ✅ | ✅ |
| Arquivos acessados por processo | ❌ | ✅ |
| Tráfego de rede por processo | ❌ | ✅ |

### Linha de comando

Gera o relatório sem abrir a janela, com a média dos segundos informados (de 1 a 60; o padrão é 10):

```powershell
.\ProcessAnalyser.exe --relatorio C:\Temp\relatorio.txt 30
```

## Tecnologias

| Tecnologia | Para que é usada |
|---|---|
| **C# e .NET 11** | Linguagem e plataforma |
| **WPF** (tema Fluent) | Interface |
| **ETW** (Event Tracing for Windows), com [TraceEvent](https://github.com/microsoft/perfview) | Ligar cada operação de disco e rede ao processo e ao arquivo |
| **PDH** (contadores de desempenho) | Uso de CPU, disco e GPU |
| **WMI**, com System.Management | Modelos de hardware, saúde dos discos e serviços do Windows |
| **API nativa do Windows** (P/Invoke) | Lista de processos, memória e temperaturas |

## Compilar

Requer o [SDK do .NET 11](https://dotnet.microsoft.com/download).

```powershell
# Executar
dotnet run

# Gerar o executável único em publish\
dotnet publish -p:PublishProfile=win-x64
```

### Estrutura

```
Collector/   Coleta de dados: ETW, contadores, processos e hardware
Analysis/    Ranking, diagnóstico, explicações dos processos e relatório
Assets/      Ícone e captura de tela
publish/     Executável pronto para download
```

## Limitações

- **Temperatura da CPU:** não é exibida, pois exigiria instalar um driver de kernel.
- **Gravações em cache:** o Windows grava muitos dados em nome do processo `System`. O app aponta o último processo que escreveu no arquivo, o que é uma estimativa.
- **Rede:** analisa o adaptador principal, e o percentual é relativo à velocidade da placa, não do plano de internet.
- **Fabricante:** é o que o próprio arquivo declara; a assinatura digital não é verificada.

## Privacidade

O ProcessAnalyser não envia dados. O botão **Pesquisar na web** abre o navegador com o nome do processo, e só quando você clica. O relatório copiado contém nomes de processos, caminhos de arquivos e endereços de rede: revise antes de compartilhar.
