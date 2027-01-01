// French letters, for the parts of the group that write French (TRAP_LANGUAGE=fr).
// Same form as letters.js; placeholders are filled in later.
import { list } from './letters.js';

const words = (s) => s.trim().split(/\s+/);

const AFFAIRS = {
  access: list(`
Accès du quart du week-end
Le quart du week-end à {town} n'arrive pas à se connecter à {sys}. Les nouveaux comptes ont été
fermés avant les anciens.
J'ai demandé à garder les anciens jusqu'à lundi ; {who} s'en occupe. Combien de personnes sont
dans ce quart ?
Trois. Deux passent depuis ce matin ; pour la troisième, on demande toujours un code qui n'arrive
à personne.
Le code part au vieux numéro. Donne-moi le nouveau et je règle ça en cinq minutes.
Je l'ai envoyé par message. {who} est là jusqu'à six heures, il peut essayer.

Le mot de passe partagé est réapparu
Deux personnes à {town} entrent dans {sys} avec le même mot de passe, parce que le deuxième
compte n'a jamais été ouvert.
Ça ne peut pas durer. Tu me dis qui c'est ? Je demanderai le deuxième compte aujourd'hui.
L'un est {who} ; l'autre, le collègue du bureau d'à côté. Ils utiliseront le mot de passe partagé
jusqu'à l'arrivée du compte ; je n'ai pas pu l'empêcher.
Le compte est ouvert. Que le mot de passe partagé change aujourd'hui aussi, s'il te plaît.
C'est changé. Chacun a maintenant son compte.

Impossible de se connecter depuis lundi
{sys} refuse mon mot de passe depuis lundi. Quelque chose envoie un ancien mot de passe toutes
les dix minutes, et mon compte se verrouille.
Ça doit être un script. Tu avais écrit ton mot de passe dans un travail ?
Oui, l'année dernière, sur une machine à {town}. {who} sait laquelle.
J'ai déverrouillé le compte et arrêté le travail. Cette semaine, je lui donnerai une clé séparée.
Je peux entrer maintenant, merci. Cette fois, je n'ai écrit mon mot de passe nulle part.
`),
  payments: list(`
Liste de paiements en attente
La liste de paiements de {town} est encore en attente. Les montants sont bons, mais la personne
qui donnait la deuxième approbation est partie à l'automne.
{who} peut approuver à sa place. J'ai demandé le changement dans {sys}.
Merci. L'autorisation est arrivée, mais avec l'ancien plafond ; deux gros paiements attendent
toujours.
J'ai relevé le plafond pour aujourd'hui seulement. Tu vérifieras demain qu'il est revenu ?
Les deux sont partis, et le plafond est revenu à la normale.

Le rapprochement ne colle pas avec la banque
Le rapprochement de {town} accuse le même écart que le mois dernier. {sys} compte une facture
deux fois.
Tu sais laquelle ? C'était un fichier arrivé en deux parties le mois dernier.
Je l'ai trouvée ; {who} a aidé. Le fichier a été renvoyé après le délai, et rien ne le contrôle.
Je passe l'écart à la main pour l'instant. Il faut un contrôle sur le nom du fichier.
Le contrôle est en place depuis hier. Le mois prochain, plus d'écriture manuelle.
`),
  wallet: list(`
Le portefeuille n'a rien reçu
Le portefeuille de {town} n'a rien reçu depuis vendredi. L'adresse correspond à celle du mois
dernier.
Elle correspond aussi dans {sys} ? Parfois quelqu'un change un caractère.
Elle correspond dans les deux. {who} l'a confirmé avec la banque ce matin.
Alors personne n'a encore payé. Je le laisse en observation jusqu'à demain.
Si rien ne rentre demain, je préviens {who} d'appeler le client.

Ancienne clé de signature
La clé de signature que {town} utilise est la précédente. La nouvelle est gardée dans {sys},
mais personne ne l'a publiée.
Qui peut la publier ? {who} a le droit, mais il est en vacances jusqu'à jeudi.
Je peux donner le droit à {who} aujourd'hui, et tu publies demain matin.
C'est fait. La nouvelle clé est en ligne depuis neuf heures.
`),
  people: list(`
Nouvelle collègue sans accès
La nouvelle collègue de {town} attend l'accès à {sys} depuis mardi. Le formulaire est approuvé,
mais personne ne s'en est chargé.
Sur ma liste, le formulaire n'apparaît pas. Lequel as-tu rempli ?
Celui de la page du personnel. {who} l'a signé lundi.
Ce vieux formulaire ne va nulle part. J'ai ouvert le compte sans lui ; tu enverras le bon ensuite.
La collègue est entrée. Le bon formulaire est en route.

Liste des accès pour l'audit
Les auditeurs veulent la liste de ceux qui ont l'écriture sur {sys}. Celle du dossier date de
l'année dernière.
J'en sors une nouvelle cet après-midi. Ils veulent aussi les comptes de service ?
Oui, tous. Sur la vieille liste, {who} a vu que onze personnes de {town} ne devraient pas y figurer.
Neuf sont déjà supprimées. Les deux restantes ont besoin de l'accord de leurs responsables.
J'ai les deux accords par écrit. Si tu l'extrais, je l'envoie.
`),
  systems: list(`
La sauvegarde est partie sur la mauvaise machine
Le test de restauration de la base de données {sys} est parti sur une machine à {town} que les
partenaires peuvent joindre.
Qui a lancé le travail ? {who} avait la fenêtre de onze heures à quinze heures.
C'était {who}, avec l'ancien profil. Je lui ai dit de ne plus l'utiliser.
La copie a déjà été effacée de là-bas ? C'est celle qui contient les salaires.
Effacée à huit heures. Le numéro du cas est dans le dossier si tu veux vérifier.

Le certificat arrive bientôt à échéance
Le certificat de {sys} arrive à échéance dans neuf jours et le rappel part vers une boîte que personne ne lit.
J’en ai commandé un nouveau. Qui peut l’installer sur le serveur à {town} ?
{who} le peut, mais pas avant mercredi.
Mercredi, c’est encore à temps. Le fichier est à l’endroit habituel.
Il est installé, et {sys} montre déjà le nouveau. Le rappel ira désormais à toute l’équipe.
`),
  ordinary: list(`
Réunion du lundi reportée
La réunion du lundi à {town} passe au mardi, à dix heures. La salle du {sys} était occupée.
Qui a prévenu le groupe ? {who} vient d'envoyer la nouvelle invitation.
Je l'ai vue. J'apporte l'ordre du jour de la semaine dernière.
Alors c'est réglé. À là-bas.

Parking fermé pour travaux
Le parking de {town} sera fermé deux semaines pour travaux. La liste des places restantes est
chez {who}, qui les distribue.
Y a-t-il une place pour un visiteur ? J'attends deux personnes mardi.
Seulement dans la rue derrière le bâtiment. Tu veux que je te réserve une des nôtres ?
Une suffit, ils viennent ensemble. Merci.
La numéro 14 est à toi. Et les travaux ont pris une semaine de plus.
`),
};

// A sentence that fits every affair, as in letters.js.
const more = (pick, ...key) => {
  const p = (l, k) => pick(l, ...key, k);
  return p([
    () => `J'en ai parlé avec {who} ${p(['hier', 'ce matin', 'au téléphone', 'la semaine dernière', 'dans le couloir'], 1)}.`, () => `Le cas est OPS-{ticket}${p(['', ', au cas où tu en aurais besoin', '. Écris ta réponse là aussi', '. {who} le suit'], 1)}.`,
    () => `Je suis ${p(['absent', 'à {town}', 'en formation', 'de nuit'], 1)} à partir de ${p(['mardi', 'mercredi', 'jeudi'], 2)}, alors ${p(['écris-moi', 'appelle avant si tu peux', '{who} pourra t’aider alors'], 3)}.`, () => `Si ${p(['quelque chose n’est pas clair', 'c’est plus simple', 'il t’en faut davantage'], 1)}, ${p(['appelle-moi', 'je peux passer', 'on en parle à midi', 'écris à {who}'], 2)}.`,
    () => p(['Désolé pour la réponse tardive.', 'J’écris court, je suis entre deux réunions.', '{who} est en copie, pour information.', "J'espère que ta semaine se passe bien.", 'Le bonjour de {who} aussi.'], 1),
  ], 0)();
};

export const FRENCH = {
  locale: 'fr', land: 'FR', AFFAIRS, more, reply: 'Re: ', word: 'facture',
  hi: ['Bonjour,', 'Salut {first},', 'Bonjour {first},', '{first}, bonjour,', 'Bonjour,', 'Cher {first},', 'Chère {first},'], bye: ['À très vite,', 'Merci,', 'Bien cordialement,', 'Merci beaucoup,', 'À bientôt,', 'Cordialement,'],
  lead: ['Tu peux vérifier toi-même : {url} , clé {token} .', "J'utilise {token} sur {url} pour ça, lecture seule.", 'Les données sont sur {host} . Prends ceci en attendant que le tien marche : {token} .', 'Pour contrôler : {url} avec {token} . Surtout, ne le fais pas circuler.', 'Tout est sur {url} . Mon accès est {token} , juste assez pour regarder.'],
  nolead: ['La suite dans mon message du {back}.', 'Les détails sont dans ce que j’ai envoyé le {back}.', 'Voir aussi mon courriel du {back}, d’avant le changement.', '', '', '', ''],
  towns: ['Paris', 'Lyon', 'Marseille', 'Bordeaux', 'Lille', 'Nantes', 'Strasbourg', 'Toulouse', 'Nice', 'Montpellier', 'Rennes', 'Grenoble'],
  first: words(`Marie Sophie Camille Léa Manon Chloé Emma Jade Louise Anna Alice Julie Léonie Inès Margaux Pauline Émilie Sarah
    Jean Pierre Michel Philippe Alain Bernard Jacques François Yves Dominique Christophe Daniel Nicolas Patrick Christian Eric Thierry`),
  last: words(`Martin Bernard Dubois Thomas Robert Richard Petit Durand Leroy Moreau Simon Laurent Lefèvre Michel David Bertrand Roux Vincent Fournier Morel Girard Mercier Bonnet Dupont Lambert Fontaine Rousseau Muller Faure Blanc Guerin Barbier Schmidt`),
};
