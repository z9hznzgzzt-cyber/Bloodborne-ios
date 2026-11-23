# Bloodborne-iOS

Projeto local para executar Bloodborne PS4 v1.09 (CUSA03173) no iOS com CPU Zero-JIT e arquivos do jogo fornecidos pelo usuário.

## Ponto de partida

- Esta pasta reúne a árvore local original e as alterações validadas no runner de Windows. A cópia de diagnóstico anterior está em `../work/windows-boot-e43014c8`.
- O [repositório privado no GitHub](https://github.com/z9hznzgzzt-cyber/Bloodborne-ios) guarda o app de diagnóstico que gerou a build 11, no commit `c343a230e9e834a4613319fa0ac95ce42a41a77a`. Ele tem histórico próprio e inclui o fluxo `smoke/zerojit`. Compare os dois projetos antes de integrar alterações ao app ou disparar um build.
- O runner passa da criação de textura após a correção de `_FLog`. O primeiro `sceGnmSubmitCommandBuffers` contém um pacote PM4 tipo 3, opcode `0x3c` (`WAIT_REG_MEM`), com 28 bytes. Isso verifica a submissão e o enquadramento do pacote.
- A ponte Metal recebe e valida os buffers GNM. A execução de PM4 pelo processador Liverpool e a apresentação do primeiro quadro ainda estão pendentes. As respostas de diagnóstico para consulta de memória e mapeamento da fila de computação vivem em `tools/boot_runner/headless_boot.c` e precisam de integração própria no runtime do iPhone.

## Reproduzir no Windows

Use Python 3, Clang, LLVM dlltool e lld-link disponíveis no PATH. O jogo está em `C:\Bloodborne\game`. O binário local e a prévia AOT de 600 funções ficam em caminhos ignorados pelo Git. A prévia acelera o teste e ainda usa o interpretador Zero-JIT.

```powershell
python -B -m unittest discover -s tests -p 'test_*.py' -q

$env:BBIOS_TEST_THREADS = '1'
$env:BBIOS_TEST_AOT = '1'
$env:BBIOS_BOOT_TIMEOUT = '120'
python -B tools/boot_runner/run_boot.py 'C:\Bloodborne\game' 'C:\Bloodborne\game\eboot.bin' 250000000
```

O marco esperado é `Checkpoint: sceGnmSubmitCommandBuffers`, seguido de `First draw buffer | bytes=28 | PM4 type=3 | opcode=0x3c` e código de saída 0.

## Próxima etapa

Integre a execução de PM4 em uma branch de renderização e use o pacote de sincronização já observado como primeiro caso de diagnóstico. Valide no Windows o que for portável e use uma captura de quadro real como evidência de apresentação no iPhone.

Mantenha dumps, arquivos do jogo e material gerado a partir do dump fora do Git e do IPA. `external/`, `build/` e `generated/aot/` são locais. Use o GitHub Actions para a etapa de compilação iOS.
