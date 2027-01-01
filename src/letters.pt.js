// Brazilian Portuguese letters, for the parts of the group that write Portuguese
// (TRAP_LANGUAGE=pt). Same form as letters.js; placeholders are filled in later.
import { list } from './letters.js';

const words = (s) => s.trim().split(/\s+/);

const AFFAIRS = {
  access: list(`
Acesso do turno de fim de semana
O turno de fim de semana em {town} não consegue entrar no {sys}. As contas novas foram fechadas antes das antigas.
Pedi para manter as antigas até segunda; {who} está cuidando disso. Quantas pessoas há naquele turno?
Três. Duas já conseguem desde a manhã, da terceira ainda pedem um código que não chega a ninguém.
O código vai para o telefone antigo. Se você me passar o número novo, resolvo em cinco minutos.
Enviei por mensagem. {who} está lá até as seis, pode testar.

A senha comum apareceu outra vez
Duas pessoas em {town} entram no {sys} com a mesma senha, porque a segunda conta nunca foi aberta.
Isso não pode continuar. Você me diz quem são? Vou pedir a segunda conta hoje.
Um é {who}, o outro é o colega da mesa ao lado. Eles vão usar a senha comum até a conta chegar;
não consegui impedir.
A conta foi aberta. Que a senha comum mude hoje também, por favor.
Mudou. Agora cada um tem a sua conta.

Chamado de login desde segunda
O {sys} não aceita a minha senha desde segunda. Alguma coisa envia a senha antiga a cada dez minutos
e a minha conta trava.
Deve ser um script. Você chegou a escrever a sua senha em algum trabalho?
Sim, no ano passado, numa máquina em {town}. {who} sabe qual é.
Destravei a conta e parei o trabalho. Esta semana vou dar a ele uma chave separada.
Agora consigo entrar, obrigado. Desta vez não escrevi a senha em lugar nenhum.
`),
  payments: list(`
Lista de pagamentos parada
A lista de pagamentos de {town} está parada outra vez. Os valores estão certos, mas quem dava a
segunda aprovação saiu no outono.
{who} pode aprovar no lugar dele. Pedi a mudança no {sys}.
Obrigado. A autorização veio, mas com o limite antigo; dois pagamentos grandes ainda estão parados.
Aumentei o limite só por hoje. Você confere amanhã se voltou ao normal?
Os dois saíram, e o limite está normal outra vez.

A conciliação não bate com o banco
A conciliação de {town} está defasada como no mês passado. O {sys} conta uma fatura duas vezes.
Você sabe qual é? Era um arquivo que veio em duas partes no mês passado.
Achei; {who} ajudou. O arquivo foi reenviado depois do tempo limite, e nada confere isso.
Por enquanto lanço a diferença à mão. Precisamos de uma conferência sobre o nome do arquivo.
A conferência entrou ontem. No mês que vem não precisa mais lançar à mão.
`),
  wallet: list(`
Carteira sem recebimento
A carteira de {town} não recebeu nada desde sexta. O endereço confere com o do mês passado.
Confere também no {sys}? Às vezes alguém troca um caractere.
Confere nos dois. {who} confirmou com o banco hoje de manhã.
Então ninguém pagou ainda. Deixo em observação até amanhã.
Se amanhã não entrar nada, aviso {who} para ligar para o cliente.

Chave de assinatura velha
A chave de assinatura que {town} usa é a anterior. A nova está guardada em {sys}, mas ninguém a publicou.
Quem pode publicar? {who} tem a permissão, mas está de férias até quinta.
Posso dar a permissão a {who} hoje, e você publica amanhã de manhã.
Feito. A chave nova já está no ar desde as nove.
`),
  people: list(`
Funcionária nova sem acesso
A colega nova em {town} espera acesso ao {sys} desde terça. O formulário está aprovado, mas ninguém
pegou para si.
Na minha lista o formulário não aparece. Qual você preencheu?
O da página de pessoal. {who} assinou na segunda.
Esse formulário antigo não vai a lugar nenhum. Abri a conta sem ele; você envia o certo depois.
A colega já entrou. O formulário correto está a caminho.

Lista de acessos para a auditoria
Os auditores querem a lista de quem tem escrita no {sys}. A da pasta é do ano passado.
À tarde tiro uma nova. Eles querem as contas de serviço também?
Querem, todas. Na lista antiga, {who} viu que onze pessoas de {town} não deveriam estar lá.
Nove já foram apagadas. As duas restantes precisam da assinatura dos gestores.
Tenho as duas assinaturas por escrito. Se você extrair, eu envio.
`),
  systems: list(`
Backup foi para a máquina errada
O teste de restauração do banco de dados {sys} foi para uma máquina em {town} a que os parceiros
têm acesso.
Quem rodou o trabalho? {who} tinha a janela das onze às três.
Foi {who}, com o perfil antigo. Já avisei para ele não usá-lo mais.
A cópia já foi apagada de lá? É a que tem os salários.
Apagada às oito. O número do chamado está no tíquete se você quiser conferir.

O certificado está para vencer
O certificado do {sys} vence em nove dias e o lembrete vai para uma caixa que ninguém lê.
Pedi um novo. Quem pode instalá-lo no servidor em {town}?
{who} pode, mas só depois de quarta-feira.
Quarta ainda dá tempo. O arquivo está no lugar de sempre.
Instalado, e o {sys} já mostra o novo. A partir de agora o lembrete vai para toda a equipe.
`),
  ordinary: list(`
Reunião de segunda remarcada
A reunião de segunda em {town} foi para terça, às dez. A sala do {sys} estava ocupada.
Quem avisou o grupo? {who} mandou o convite novo agora há pouco.
Eu vi. Levo a pauta da semana passada.
Então está fechado. Nos vemos lá.

Estacionamento fechado pela obra
O estacionamento de {town} fica duas semanas fechado pela obra. A lista das vagas restantes está
com {who}, que reparte.
Há vaga para visita? Espero duas pessoas na terça.
Só na rua atrás do prédio. Quer que eu reserve uma das nossas?
Uma basta, vêm juntas. Obrigado.
A de número 14 é sua. E a obra foi adiada uma semana.
`),
};

// A sentence that fits every affair, as in letters.js.
const more = (pick, ...key) => {
  const p = (l, k) => pick(l, ...key, k);
  return p([
    () => `Falei com {who} sobre isso ${p(['ontem', 'hoje de manhã', 'por telefone', 'semana passada', 'no corredor'], 1)}.`, () => `O chamado é OPS-{ticket}${p(['', ', caso você precise', '. Escreva a resposta lá também', '. {who} está com ele'], 1)}.`,
    () => `Estou ${p(['ausente', 'em {town}', 'em treinamento', 'no turno da noite'], 1)} a partir de ${p(['terça', 'quarta', 'quinta'], 2)}, então ${p(['escreva', 'ligue antes, se puder', '{who} pode ajudar você então'], 3)}.`, () => `Se ${p(['algo não ficar claro', 'for mais fácil', 'você precisar de mais'], 1)}, ${p(['me ligue', 'posso passar aí', 'falamos ao meio-dia', 'escreva para {who}'], 2)}.`,
    () => p(['Desculpe a resposta atrasada.', 'Escrevo curto, estou entre duas reuniões.', '{who} está em cópia, para ficar sabendo.', 'Espero que a sua semana vá bem.', '{who} manda lembranças.'], 1),
  ], 0)();
};

export const PORTUGUESE = {
  locale: 'pt-BR', land: 'BR', AFFAIRS, more, reply: 'Re: ', word: 'fatura',
  hi: ['Olá,', 'Oi {first},', 'Bom dia,', '{first},', 'Oi,', 'Prezado {first},', 'Olá {first},'], bye: ['Abraços,', 'Obrigado,', 'Atenciosamente,', 'Obrigada,', 'Até logo,', 'Cumprimentos,'],
  lead: ['Dá para ver você mesmo: {url} , chave {token} .', 'Uso {token} em {url} para isso, só leitura.', 'Os dados estão em {host} . Use isto até o seu funcionar: {token} .', 'Para conferir: {url} com {token} . Por favor, não repasse.', 'Tudo está em {url} . O acesso que tenho é {token} , basta para olhar.'],
  nolead: ['Mais na minha mensagem de {back}.', 'Os detalhes estão no que enviei em {back}.', 'Veja também meu e-mail de {back}, de antes da mudança.', '', '', '', ''],
  towns: ['São Paulo', 'Rio de Janeiro', 'Belo Horizonte', 'Salvador', 'Fortaleza', 'Porto Alegre', 'Curitiba', 'Recife', 'Manaus', 'Belém', 'Goiânia', 'Campinas'],
  first: words(`Maria José Ana Francisca Juliana Fernanda Patrícia Aline Sandra Camila Bruna Larissa Beatriz Amanda Letícia
    João Antônio Francisco Carlos Paulo Pedro Lucas Gabriel Rafael Daniel Felipe Bruno Eduardo Jorge Ricardo Luís Henrique Miguel Thiago André Fábio Leandro Vinícius Rodrigo Marcelo`),
  last: words(`Silva Santos Oliveira Souza Pereira Costa Rodrigues Almeida Nascimento Lima Araújo Fernandes Carvalho Gomes Martins Ribeiro Dias Teixeira Moreira Correia Cardoso Rocha Alves Monteiro Mendes Barros Freitas Pinto Cavalcanti Ferreira Barbosa`),
};
