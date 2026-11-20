# Bloodborne-iOS

## ZeroJITSmoke

O alvo de diagnóstico para iOS ARM64 executa uma função x86-64 sintética. O resultado esperado é `42`, com um despacho AOT e três passos no interpretador. O app usa o resultado para selecionar a cor de um quadro sintético e o apresenta via MetalFX temporal.

No macOS com Xcode e XcodeGen, rode `bash smoke/zerojit/build_ios.sh`. No GitHub, o workflow **Zero-JIT smoke IPA** verifica a CPU no host, compila o app e disponibiliza `ZeroJITSmoke-unsigned.ipa` em Artifacts. O fixture traz apenas o shard sintético, o registro AOT e os bytes da função de teste.
