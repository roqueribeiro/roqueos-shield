// Esteira Jenkins da familia (roqueribeiro/roqueos-ecosystem#94). Este arquivo so chama a
// biblioteca: o gate mora em scripts/gate.sh (os jobs do ci.yml que cabem num agente Linux
// sem Docker). A publicacao da imagem segue no Actions, por tag.
@Library('roqueos') _
roqueosPipeline(stack: 'node', principal: 'main', gate: 'bash scripts/gate.sh')
