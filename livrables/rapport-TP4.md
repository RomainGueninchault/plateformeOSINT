# IT320 – TP 4 – Groupe 10

## Partie A : workflow ransomware-watch

Le workflow tourne toutes les 6 h. Il interroge `https://api.ransomware.live/v2/recentvictims`, et si la requête échoue (ou en exécution manuelle) il lit la copie figée `data/ransomware/recentvictims.json`. Les victimes passent ensuite dans un filtre, puis dans Ollama, puis dans une validation, avant d'être envoyées à MISP. Un mail part seulement si la victime fait partie de nos membres.

Le filtre garde une victime si elle est à la fois dans le secteur Manufacturing et en France (variables `WATCH_SECTOR` et `WATCH_COUNTRY`), ou si son nom est dans `data/membres.txt`. On compare les noms en minuscules. Sur la copie figée, on retrouve bien PME Fictive SAS, Atelier Girondin de Mécanique et Logistique du Sud-Ouest (membres), ainsi que Forges de Lorraine SA (secteur et pays). Tessile Veneto SRL passe aussi, car elle est déclarée FR et Manufacturing. Nordic Tools AB n'est pas retenue. Sur l'API réelle du 1er décembre, aucune victime n'était française dans l'industrie, donc le filtre ne sortait rien, ce qui est normal.

Ollama renvoie un résumé en 3 lignes, une priorité et une justification. La validation vérifie simplement que le nom de la victime et celui du groupe renvoyés par le modèle apparaissent tels quels dans le texte qu'on lui a envoyé. Si ce n'est pas le cas, la réponse est écrite dans `out/ransomware-rejets.jsonl` et ne va pas dans MISP.

L'événement MISP contient un objet `victim`, le résumé en commentaire, le lien de revendication, les tags `tlp:amber` et `workflow:ia-non-verifie`, et le tag de galaxie Ransomware du groupe. Deux problèmes rencontrés en le construisant :

- MISP ignorait l'objet `victim` sans aucune erreur tant qu'on ne précisait pas `template_uuid` et `template_version` ;
- le tag de galaxie ne se rattache au cluster que si le nom correspond. La casse ne compte pas, mais les espaces si : « thegentlemen » ne trouve pas « the gentlemen ». Certains groupes (« Booba Project ») n'existent pas du tout dans la galaxie.

Pour la notification, il a fallu aller chercher `est_membre` dans le nœud qui prépare l'événement, parce que la réponse de MISP remplace les données de l'item.

## Partie B1 : ce que retire le script misp-vers-opencti.py

On a exporté l'événement 21 (Honeypot Cowrie) avec `misp-vers-opencti.py 21 10`. Le fichier obtenu fait 264 objets STIX. Le script a retiré 35 objets network-traffic, la définition du marquage TLP:GREEN et 60 phases de kill chain « misp-category ». Il a aussi renommé l'organisation et le report.

**Question : pour chaque objet retiré ou renommé, que perd-on, et pourquoi a-t-il fallu le faire ?**

*Définition du marquage TLP:GREEN.* On ne perd quasiment rien : le report garde la référence vers TLP:GREEN, et OpenCTI connaît déjà ce marquage sous le même identifiant. Il fallait la retirer parce qu'un compte non administrateur n'a pas le droit de créer une définition de marquage, même identique.

*Phases de kill chain « misp-category ».* MISP range chaque indicateur dans une fausse kill chain qui reprend juste sa catégorie (Network activity, Payload delivery…). On perd cette catégorie en tant que phase, mais elle reste visible dans les labels. Créer une kill chain est réservé aux admins, et de toute façon ce n'en est pas une vraie.

*Organisation renommée « Groupe 10 (IT320) ».* On perd le nom exact de notre organisation MISP. Sans ça, comme tous les MISP s'appellent GroupeXX-IT320 par défaut, OpenCTI aurait fusionné les dix groupes en un seul auteur et on ne saurait plus qui a observé quoi.

*Report préfixé « Groupe 10 — ».* On perd le titre exact de l'événement. Sinon, les dix reports « Honeypot Cowrie » du même jour auraient été fusionnés en un seul.

*Objets network-traffic remplacés par l'IP.* C'est la perte la plus importante : le port, le protocole et le sens de la connexion disparaissent, il ne reste que l'adresse. Le script le fait à cause d'un bug d'OpenCTI 6.9.29 : quand un autre groupe a déjà importé la même IP, l'objet network-traffic est refusé et le report qui le contient échoue aussi.

## Partie B2 : import dans OpenCTI

**Question : comment le tag MISP tlp:green est-il devenu un marquage OpenCTI ?**

À l'export STIX, MISP transforme le tag `tlp:green` en référence (`object_marking_refs`) vers l'identifiant standard de TLP:GREEN défini par STIX 2.1. Cet identifiant est le même partout, donc OpenCTI l'a reconnu et a appliqué son propre marquage TLP:GREEN au report. Ce n'est donc pas un simple label, c'est un vrai marquage qui joue sur qui peut voir l'objet. Dans notre fichier, seul le report porte ce marquage, pas les indicateurs.

À noter : dans MISP, l'événement est en distribution « Your organisation only » alors qu'il est tagué tlp:green, et MISP affiche un avertissement pour cette incohérence. Cette distribution n'est pas reprise dans le fichier STIX.

**Question : que sont devenus source:honeypot et misp:tool=… ?**

Ils sont devenus de simples labels sur le report, à côté de « Threat-Report ». Ce sont des étiquettes en texte libre : OpenCTI les affiche mais ne les interprète pas. `source:honeypot` reste utile pour un lecteur. `misp:tool="MISP-STIX-Converter"` ne fait que décrire l'outil de conversion, donc ça n'apporte rien. Les tags des attributs (`misp:type`, `misp:category`) deviennent eux aussi des labels sur chaque indicateur.

**Question : combien de groupes ont déjà importé l'IP la plus active ?**

Notre IP la plus active est 203.0.113.31 (94 sessions), suivie de 203.0.113.132 et 203.0.113.244 (80 sessions chacune). Dans l'onglet des conteneurs de 203.0.113.31 sur OpenCTI : 6 reports.

**Question : une même IP vue par plusieurs membres, c'est ce que la base partagée apporte. Pourquoi est-ce ici sans valeur de renseignement ?**

D'abord parce que ces adresses ne sont pas réelles : elles sont toutes dans 203.0.113.0/24 et 198.51.100.0/24, des plages réservées à la documentation (RFC 5737). Ensuite parce que tous les groupes ont rejoué le même échantillon Cowrie fourni pour le TP. Voir la même IP chez dix groupes ne veut pas dire que dix capteurs différents ont vu le même attaquant, c'est juste le même fichier importé dix fois. Une observation partagée n'a de valeur que si les sources sont indépendantes. Et même avec de vraies données, les IP qui font du brute-force SSH sont surtout des scanners et des machines de botnet, qui changent souvent : ça donne du volume plus que du renseignement.

## Partie B3 : lien avec ATT&CK

On a relié l'indicateur de 203.0.113.31 à la technique T1110.001 (Password Guessing) avec une relation « indicates ». C'est ce que fait un honeypot SSH : il voit des gens essayer des mots de passe.

Pour SILEX-7, le rapport `data/rapport-acteur.txt` cite les techniques T1566.001, T1204.002, T1059.001, T1047, T1021.001, T1567.002, T1486 et T1490. On a ajouté une relation « uses » vers T1110.001 car c'est celle qu'on a identifié vers Honey Pot.

Sur la page de T1110.001, on voit notre relation « indicates », mais aussi une relation « uses » depuis SILEX-7, alors que le rapport sur SILEX-7 ne parle pas de cette technique. C'est exactement le piège du TP : en regardant la vue Knowledge, on pourrait croire que nos attaquants SSH sont liés à SILEX-7. En réalité, partager une technique aussi courante que la devinette de mots de passe ne dit rien de l'attaquant. Rien ne relie nos IP à SILEX-7.

Ça montre bien la différence entre les deux outils : MISP sert à stocker et partager des indicateurs, OpenCTI sert à relier des connaissances (acteurs, techniques, indicateurs). Mais un lien dans le graphe n'est pas une preuve, c'est à l'analyste de faire la différence.

## Partie B4

Le paragraphe OpenCTI est dans le README de la plateforme, section « OpenCTI », avec la capture de la page T1110.001. L'instance a été coupée avant qu'on puisse capturer le report.
