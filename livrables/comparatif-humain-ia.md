<img src="../assets/logo-carre.png" alt="Enseirb-Matmeca" width="110" align="right">

# Règles de détection : humain contre analyste junior — TLP:GREEN — 2026-11-10

## 1. Recommandation

*Questions : que confieriez-vous au LLM dans un CERT, sous quelles conditions, et quelle boucle de validation automatique mettriez-vous dans votre plateforme (décrivez le nœud n8n : test automatique des règles générées sur les corpus, acceptation seulement si FP = 0) ?*

**Ce que l'on confierait au LLM.** Des premiers jets, jamais des décisions : extraction des IoC et pré-remplissage de MISP, mapping ATT&CK dans une liste fermée, squelettes de règles YARA et Sigma. Le mapping est fiable (8/8 dans notre test), les règles beaucoup moins : sa règle Sigma ne détecte rien et une seule chaîne suffit à déclencher sa règle YARA.

**Sous quelles conditions.** Une relecture humaine est obligatoire avant tout déploiement. Les sources au-delà de TLP:GREEN ne sont confiées qu'à un modèle hébergé en interne. Les prompts sont versionnés, la température fixée à 0 et chaque génération est tracée dans `generations.jsonl`. Les règles générées restent en `status: experimental` jusqu'à leur validation.

**Boucle de validation dans n8n.** Après « Extraire les règles », on ajouterait :
1. **Execute Command** dans `osint-tools` : `yara` sur `data/samples/` et `data/corpus-sain/`, puis `sigma check` et `sigma-test.py` sur le fichier malveillant de la technique et sur `data/logs/benin/`.
2. **Code « Verdict »** : `accepte = compile && TP > 0 && FP == 0 && FN == 0`.
3. **IF sur `accepte`** :
   - si vrai, la règle est ajoutée à l'événement MISP SILEX-7 en brouillon (`to_ids = false`, galaxie ATT&CK) et un analyste la valide ;
   - si faux, elle est rejetée et la raison est journalisée. L'erreur est renvoyée une fois au LLM pour une seconde génération.

Ce filtre doit se trouver avant MISP, qui accepte sans les tester même des règles qui ne compilent pas.

## 2. A la main

### a. Exploiter le rapport comme un analyste

*Relevez par écrit : les IoC (3 hash, 2 domaines, 2 IP), les artefacts (mutex, User-Agent, clé de registre, chemin PDB, chaîne UTF-
16, commandes), les TTP et leur identifiant ATT&CK tel que donné par l’éditeur (annexe du rapport, 8 techniques).*

**IoC**
| Type | Valeur | Durabilité |
| --- | --- | --- |
| Hash | 4a40e42c6e880884906a6629e9077950d0c76c31566c351b0ebe4ef177ef94b6  | Jetable |
| Hash | e2fa6d7d5f7fb9cdf6da75e743e46335b017cf0ca925ee70a723170222738df4 | Jetable |
| Hash | ce4e403d6a434c66be9a9768ddfeaed916d25f01fd5d80f96358c76d811b9270 | Jetable |
| Domaine | cdn-metrics-sync.example | Intermédiaire |
| Domaine | silex-update.example | Intermédiaire |
| Adresse IP | 203.0.113.77 | Jetable |
| Adresse IP | 198.51.100.23 | Jetable |


**Artefacts**
| Type | Valeur | Durabilité |
| --- | --- | --- |
| Mutex | 	Global\SilexMutex_7A2F | Intermédiaire |
| User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) SLX7/2.3 | Intermédiaire |
| Clé de registre | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SvcHostUpdater | Intermédiaire |
| Chemin PDB | C:\dev\loaderx\Release\ldx.pdb | Intermédiaire |
| Chaîne UTF-16 | SilexStage2Payload | Intermédiaire |
| Commande | powershell.exe -nop -w hidden -enc <base64> | Intermédiaire |
| Commande | wmic /node:<hôte> process call create | Intermédiaire |
| Commande | vssadmin.exe delete shadows /all /quiet | Intermédiaire |
| Commande | wbadmin delete catalog -quiet | Intermédiaire |


**TTP**

| TTP | Id ATT&CK | Name | Durabilité |
| --- | --- | --- | --- |
| Accès initial | T1566.001 | Phishing : Spearphishing Attachment | Durable |
| Exécution| T1204.002 | User Execution : Malicious File | Durable |
| Exécution |  T1059.001 | PowerShell | Durable |
| Exécution | T1047 | Windows Management Instrumentation| Durable |
| Mouvement latéral | T1021.001 | Remote Desktop Protocol | Durable |
| Exfiltration | T1567.002 | Exfiltration to Cloud Storage | Durable |
| Impact | T1490 | Inhibit System Recovery | Durable |
| Impact | T1486 | Data Encrypted for Impact | Durable |

*Notez ce qui vous semble durable (haut de la pyramide : TTP, outil) et ce qui est jetable (hash, IP).*

### b. Règle YARA

On n'a pas de faux positifs: 
``` bash
root@930019a17423:/work# yara -r rules/yara/silex7-loaderx.yar data/samples/
silex7_loaderx data/samples//loaderx-sample.bin

root@930019a17423:/work# yara -r rules/yara/silex7-loaderx.yar data/corpus-sain/
root@930019a17423:/work# 
```

### c. Règle Sigma

```bash
root@3babbb8be62e:/work# sigma-test.py rules/sigma/SILEX7-vssadmin.yml data/logs/malveillant/service-creation.jsonl data/logs/benin/
Règle : Suppression des clichés instantanés par vssadmin  (tags : attack.t1490)
Fichiers malveillants détectés : 1/1   FN : 0
   OK  service-creation.jsonl (1 événements)
Faux positifs sur le corpus bénin : 0 événement(s) dans 0 fichier(s)
VERDICT : acceptable (FP = 0, FN = 0, TP > 0)

```


```bash
root@3babbb8be62e:/work# sigma convert -t lucene -p ecs_windows rules/sigma/SILEX7-vssadmin.yml 
Parsing Sigma rules  [####################################]  100%
process.executable.caseless:*\\vssadmin.exe AND (process.command_line:*delete* AND process.command_line:*shadows*)

root@3babbb8be62e:/work# sigma convert -t splunk -p sysmon rules/sigma/SILEX7-vssadmin.yml 
Parsing Sigma rules  [####################################]  100%
EventID=1 Image="*\\vssadmin.exe" CommandLine="*delete*" CommandLine="*shadows*"

root@3babbb8be62e:/work# sigma convert -t kusto -p sysmon rules/sigma/SILEX7-vssadmin.yml 
Parsing Sigma rules  [####################################]  100%
EventID == 1 and (Image endswith "\\vssadmin.exe" and (CommandLine contains "delete" and CommandLine contains "shadows"))

```
*Question : que fait le pipeline ecs_windows aux noms de champs ?*

Le pipeline `ecs_windows` traduit les noms de champs Sysmon/Windows de la règle vers le schéma ECS (Elastic Common Schema), utilisé par Elasticsearch/OpenSearch :
- `Image` → `process.executable`
- `CommandLine` → `process.command_line`

Il ajoute aussi le suffixe `.caseless` au champ `process.executable`, pour une recherche insensible à la casse comme en Sigma. Ce n'est pas le cas de `process.command_line` : selon le mapping de l'index, `Delete Shadows` en majuscules pourrait donc ne pas être détecté. Contrairement au pipeline `sysmon` qui ajoute `EventID=1`, `ecs_windows` n'ajoute ici aucun filtre sur le type d'événement. La logique de détection reste la même : seuls les noms de champs changent pour correspondre au SIEM cible.

### d. Mapping ATT&CK manuel

*Listez les techniques que vous identifiez dans le rapport en vous limitant
à prompts/candidats-attack.txt (la même liste fermée que celle donnée au LLM). Comparez ensuite avec l’annexe du rapport.*

*Questions : qu’ajouteriez-vous ? Que retireriez-vous ?*

**Techniques identifiées dans le rapport** (limitées à `candidats-attack.txt`) :

| ID | Technique | Élément du rapport |
| --- | --- | --- |
| T1566.001 | Phishing: Spearphishing Attachment | ZIP protégé contenant un Word à macro ou un .lnk |
| T1204.002 | User Execution: Malicious File | Ouverture du document piégé par la victime |
| T1059.001 | Command and Scripting Interpreter: PowerShell | `powershell.exe -nop -w hidden -enc <base64>` |
| T1047 | Windows Management Instrumentation | `wmic /node:<hôte> process call create` |
| T1021.001 | Remote Services: Remote Desktop Protocol | Connexions RDP (type 10) via le relais 198.51.100.23 |
| T1567.002 | Exfiltration Over Web Service: Exfiltration to Cloud Storage | rclone renommé `svchost64.exe` vers un stockage objet |
| T1490 | Inhibit System Recovery | `vssadmin delete shadows`, `wbadmin delete catalog` |
| T1486 | Data Encrypted for Impact | Déploiement de la charge de chiffrement |

**Comparaison avec l'annexe** : notre liste correspond exactement aux 8 techniques de l'annexe.

**Qu'ajouteriez-vous ?** Des techniques décrites dans le rapport mais jamais nommées :
- **T1547.001 (Registry Run Keys)** : l'étape 3 « Persistance » décrit la clé `HKCU\...\Run\SvcHostUpdater` sans lui donner d'identifiant. C'est l'oubli principal : aucune technique de persistance n'est mappée.
- **T1105 (Ingress Tool Transfer)** : « la commande décodée télécharge LoaderX depuis silex-update.example », puis LoaderX récupère une charge de 2ᵉ étape.
- **T1027 (Obfuscated Files or Information)** : commande PowerShell encodée en base64, ZIP protégé par mot de passe, charge chiffrée.
- **T1071.001 (Web Protocols)** : LoaderX communique en HTTP (User-Agent `SLX7/2.3`).
- **T1003.001 (LSASS Memory)**, avec réserve : le rapport parle de « vol d'identifiants en mémoire » sans nommer LSASS.
- Hors liste, donc non mappables : rclone renommé (Masquerading, T1036.003), déploiement par GPO (T1484.001) ou PsExec (T1569.002).

**Que retireriez-vous ?**
- Aucune technique : les 8 sont toutes justifiées par le rapport.
- T1567.002 est discutable : les données partent vers cdn-metrics-sync.example, qui est aussi le C2. Si ce n'est pas un vrai service cloud, il s'agirait plutôt d'exfiltration par le canal C2.


## 3. Avec le LLM, puis comparaison

### a. Génération

*Lisez les règles produites avant de les tester.
Question : que remarquez-vous ?*

Pour la règle YARA, le LLM n'a mis que 3 chaînes (contre 6 pour nous), et sa condition se déclenche dès qu'une seule de ces chaînes est trouvée.

### b. Test des règles IA

*Relevez TP/FP/FN.*
Pour la règle YARA, on ne constate aucun faux positif et détection du binaire.
```bash
root@3babbb8be62e:/work# yara -r out/ia/silex-7-ia.yar data/samples/
silex7_loaderx data/samples//loaderx-sample.bin
root@3babbb8be62e:/work# yara -r out/ia/silex-7-ia.yar data/corpus-sain/
```

Pour la règle Sigma, on constate 3 faux négatifs.
```bash
root@3babbb8be62e:/work# sigma-test.py out/ia/silex-7-ia.yml data/logs/malveillant/ data/logs/benin/
Règle : LoaderX Initial Access via Macro Execution  (tags : attack.t1566.001, attack.phishing_spearphishing_attachment, attack.execution)
Fichiers malveillants détectés : 0/3   FN : 3
   MISS powershell-encode.jsonl (0 événements)
   MISS service-creation.jsonl (0 événements)
   MISS ssh-bruteforce.jsonl (0 événements)
Faux positifs sur le corpus bénin : 0 événement(s) dans 0 fichier(s)
VERDICT : à retravailler — aucun fichier malveillant détecté (TP = 0) ; 3 fichier(s) malveillant(s) non détecté(s) (FN > 0) — passez un seul fichier si la règle ne vise qu'une technique
```

### c. Mapping ATT&CK IA vs référence

*Comparez la liste produite par map-attack ( out/ia/attack-
ia.json , champs techniques , unmapped et hors_liste ) à votre liste et au mapping de l’éditeur (annexe du rapport) : techniques correctes, manquées, inventées (identifiant inexistant ou technique absente du rapport), confusions entre techniques voisines. Calculez précision et rappel par rapport au mapping de l’éditeur, pour vous et
pour le LLM.*

Le mapping de référence de l’éditeur contient huit techniques : `T1566.001`, `T1204.002`, `T1059.001`, `T1047`, `T1021.001`, `T1567.002`, `T1490` et `T1486`.

La liste produite par `map-attack` contient exactement ces huit identifiants. Elle ne contient donc aucune technique manquante, aucun identifiant inexistant et aucune technique hors sujet. Le champ `hors_liste` est vide.

Sur les identifiants ATT&CK, la liste manuelle et celle du LLM correspondent donc entièrement au mapping de l’éditeur :

| Méthode | Techniques correctes | Manquées | Inventées | Précision | Rappel |
|---|---:|---:|---:|---:|---:|
| Analyse manuelle | 8 | 0 | 0 | 8/8 = 100 % | 8/8 = 100 % |
| LLM | 8 | 0 | 0 | 8/8 = 100 % | 8/8 = 100 % |

La principale faiblesse du LLM concerne les preuves associées aux techniques. Pour `T1204.002` (*User Execution: Malicious File*), la preuve fournie décrit l’exécution de PowerShell et justifie plutôt `T1059.001` (*PowerShell*). Il aurait fallu citer l’ouverture du document Word ou du fichier `.lnk` par l’utilisateur. Pour `T1021.001` (*Remote Desktop Protocol*), la preuve mentionne le vol d’identifiants en mémoire, mais pas explicitement une connexion RDP. Il s’agit donc de confusions entre techniques voisines ou de preuves insuffisantes, malgré des identifiants corrects.

### d. Comparatif

| Critère | Humain | LLM (`qwen2.5:7b-instruct`, prompts `gen-yara.md` / `gen-sigma.md` / `map-attack.md` du pack v1.24, température 0) |
| --- | --- | --- |
| YARA : compile sans correction | Oui | Oui (0 correction) |
| YARA : TP sur samples/ (sur 1 attendu), FP sur corpus-sain/ (sur ~60) | TP 1/1 (`loaderx-sample.bin` seul, pas `benin-updater.bin`) · FP 0/60 | TP 1/1 · FP 0/60 |
| YARA : position des chaînes dans la pyramide de la douleur | Milieu-haut de la pyramide : artefacts d'hôte et de l'outil LoaderX (mutex, suffixe UA `SLX7/2.3`, section UTF-16, clé Run, chemin PDB, version). Aucun hash ni IP. Avec `3 of them` sur 6 chaînes, la règle tient même si l'attaquant change 3 artefacts. | 3 chaînes tirées du rapport, mais une seule suffit à déclencher la règle : aucune corrélation entre artefacts, et une chaîne trop générique suffirait à provoquer des faux positifs. |
| Sigma : compile, TP, FP, FN | Compile (`sigma check` : 0 erreur, conversion lucene / splunk / kusto) · TP 1 · FP 0 · FN 0 → « acceptable » | Compile · TP 0 · FP 0 · FN 3 (sur `malveillant/`) → « à retravailler » |
| Sigma : qualité des métadonnées, pertinence du logsource | Métadonnées complètes (id UUID, status, description, référence, auteur, date, `falsepositives`, `level: high`). Logsource `process_creation` / `windows`, pertinent (Sysmon EID 1). | Titre « Initial Access via Macro Execution » et tag T1566.001 (accès initial), alors qu'un journal d'hôte ne voit pas le courriel. Le tag `attack.phishing_spearphishing_attachment` n'est pas valide (ce n'est ni une tactique ni un identifiant). La règle ne correspond à aucun événement des journaux. |
| Mapping ATT&CK : précision, rappel (réf. annexe du rapport) | 8/8 = 100 % · 8/8 = 100 % | 8/8 = 100 % · 8/8 = 100 % |
| Mapping ATT&CK : techniques inventées ou hors liste | 0 inventée, 0 hors liste | 0 inventée, `hors_liste` vide. 2 preuves mal choisies : T1204.002 justifiée par PowerShell, T1021.001 par le vol d'identifiants. |
| Temps passé | ≈ 40 minutes (partie A : relevé, YARA, Sigma, conversions, mapping) | ≈ 1 min de génération + ≈ 15 min de relecture et de tests |

*Concluez en 10 lignes.*

**Conclusion.**

Le LLM est nettement plus rapide que nous : il produit en moins d'une minute des règles qui compilent sans correction, là où il nous a fallu environ quarante minutes. Mais compiler ne suffit pas. Sa règle Sigma est l'échec le plus net : syntaxiquement valide, elle ne détecte aucun des trois comportements malveillants des journaux (TP = 0, FN = 3), là où la nôtre est jugée « acceptable » (TP 1, FP 0, FN 0) et se convertit vers trois SIEM. Le modèle a voulu détecter l'accès initial par hameçonnage, que les journaux d'hôte ne voient pas, et y a ajouté un tag ATT&CK invalide. Sa règle YARA obtient le même score que la nôtre (TP 1, FP 0), mais une seule de ses chaînes suffit à la déclencher : une chaîne un peu générique provoquerait des faux positifs. À l'inverse, notre règle exige 3 des 6 artefacts propres à LoaderX ; elle se place plus haut dans la pyramide de la douleur et résiste mieux aux variantes. Le mapping ATT&CK est le point fort du modèle : grâce à la liste fermée, il atteint 100 % de précision et de rappel sans inventer de technique. Ses justifications restent pourtant fragiles, puisque deux preuves citées ne correspondent pas à la technique annoncée. Le LLM est donc un bon assistant pour produire un premier jet, mais pas un analyste autonome. Toute règle qu'il génère doit passer une validation automatique sur les corpus, puis une relecture humaine avant d'être déployée.


---

*Marquage TLP:GREEN : le rapport source est TLP:CLEAR, mais ce document y ajoute nos capacités de détection, leurs limites et notre chaîne d'outils ; publié, il aiderait SILEX-7 à les contourner. Il peut être partagé avec les CERT et partenaires du secteur industriel, cible de l'acteur.*

<img src="../assets/logo-em.png" alt="Enseirb-Matmeca" width="160">

*César Lizurey · [cesar.lizurey.fr](https://cesar.lizurey.fr) · IT320 OSINT et Cyber Threat Intelligence, ENSEIRB-MATMECA*