# Bloodborne-iOS

## Diagnóstico iOS

O app **Bloodborne** inclui um alvo de diagnóstico para iOS ARM64 que executa uma função x86-64 sintética. O resultado esperado é `42`, com um despacho AOT e três passos no interpretador. O app usa o resultado para selecionar a cor de um quadro sintético e o apresenta via MetalFX temporal.

No macOS com Xcode e XcodeGen, rode `bash smoke/zerojit/build_ios.sh`. No GitHub, o workflow **Zero-JIT smoke IPA** verifica a CPU no host, compila o app e disponibiliza `Bloodborne-unsigned.ipa` em Artifacts. O fixture traz apenas o shard sintético, o registro AOT e os bytes da função de teste.

No iPhone, toque em **Abrir arquivo** para escolher um arquivo externo pelo app Arquivos. Se o arquivo estiver cinza, toque em **Abrir pasta do jogo**, entre na pasta que contém `eboot.bin` e confirme a seleção da pasta. O app procura o arquivo na raiz da pasta escolhida. O diagnóstico lê o arquivo inteiro em blocos e exibe o total de bytes e o SHA-256. A seleção vale para essa leitura. Os dados escolhidos não são incorporados ao IPA.

Para ler sem o seletor, copie `eboot.bin` ou a pasta `game` para **Arquivos → No Meu iPhone → Bloodborne**. Volte ao app e toque em **Ler pasta local**.

O app salva `Diagnostico.log` em **Arquivos → No Meu iPhone → Bloodborne**. **Compartilhar log** abre a folha de compartilhamento. O diagnóstico acrescenta eventos de inicialização, CPU, MetalFX, leitura externa e pressão de memória com data e hora. Os registros de leitura incluem a contagem de bytes ou domínio e código do erro.
