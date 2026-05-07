# Analyse de Javelin : obfuscation, virtualisation et mécanismes de détection

## Introduction

Dans l’univers en évolution constante du jeu en ligne, la frontière entre intégrité du jeu et pratiques de triche reste particulièrement sensible. D’un côté, les systèmes anti-cheat se complexifient en multipliant les mécanismes d’obfuscation, de télémétrie et de détection. De l’autre, les tricheurs s’adaptent continuellement et cherchent à contourner ces défenses tout en restant sous les radars.

Un échange récent lors d’un talk de BACK.ENGINEERING Lab à la conférence RE//verse a relancé ce sujet. Pendant une présentation technique consacrée à l’obfuscation, un employé d’EA a posé une question simple mais révélatrice :

> “Is there anything we should do outside of just buy your protection?”

La réponse qui a suivi était volontairement provocatrice :

> “You should just buy our stuff lol […] cheaters are never going to figure this out […]”

Sans chercher à interpréter cette affirmation, elle soulève une curiosité technique légitime : qu’est-ce qui rend certains systèmes de protection perçus comme “impossibles à comprendre” ?

Ce write-up propose d’explorer cette question à travers l’analyse de **Javelin**, l’anti-cheat développé par Electronic Arts. L’objectif n’est ni de contourner ni de casser ces mécanismes, mais d’en comprendre les principes architecturaux et les choix de conception.

Nous verrons que Javelin repose sur une approche méthodique, difficile à analyser et coûteuse à contourner. L’analyse se concentre principalement sur trois aspects :

- l’utilisation de **couches d’obfuscation et de virtualisation** ;
- des mécanismes de **capture d’écran destinés à des analyses plus approfondies**, potentiellement automatisées ou humaines ;
- des techniques de **détection de comportements suspects**.

---

## Analyse du module chargé dans le jeu

À première vue, on observe une discontinuité dans la liste des modules chargés par le jeu :

![Image1](images/image0.png)

Un premier point notable est que le module conserve une adresse virtuelle stable jusqu’au redémarrage du système, ce qui correspond au comportement attendu d’un chargement classique.

Cependant, comme visible sur la capture, sa mémoire est marquée en `MEM_PRIVATE`. Cela suggère que le module pourrait être initialement chargé de manière conventionnelle, puis retiré des structures de suivi via un mécanisme de type *unlink*, ou plus probablement chargé via *manual mapping*. L’objectif serait alors d’empêcher sa récupération triviale via `GetModuleHandle`, le PEB ou les mécanismes classiques d’énumération de modules.

Au moment de la rédaction, je n’ai pas encore réussi à récupérer le module avant son initialisation complète dans le contexte du jeu.

À l’aide d’un driver, j’ai néanmoins pu effectuer un dump propre du binaire afin de poursuivre l’analyse statique.

---

## Couche d’obfuscation

Le chargement du binaire dans IDA révèle immédiatement un code fortement obfusqué.

La résolution des API est effectuée dynamiquement, principalement via des chaînes chiffrées et des mécanismes de virtualisation.

### Déchiffrement des chaînes

Le chiffrement des chaînes est relativement simple à inverser. Il repose sur un XOR basique :

```c
byte* DecryptString(byte *encStr, unsigned int size, char xorKey, byte *out)
{
  if (size < 0xC8)
  {
    out[size] = 0;

    for (int i = 0; i < size; i++)
      out[i] = (i + xorKey) ^ encStr[i];

    return out;
  }
  else
  {
    *out = 0;
    return out;
  }
}
```

Cela m’a permis de récupérer une partie significative des API utilisées par le module :

```text
GetLastError
vcruntime140
__C_specific_handler
NtAllocateVirtualMemory
NtFreeVirtualMemory
user32
GetMonitorInfoW
VirtualFree
VirtualAlloc
win32u
NtGdiDdDDIEscape
NtDxgkEnumAdapters3
NtGdiDdDDICloseAdapter
d3d9.dll
Direct3DCreate9
Sleep
SetThreadPriority
SetThreadAffinityMask
GetSystemInfo
EnumDisplaySettingsW
kernel32
...
```

---

## Couche VM

La partie la plus complexe réside dans la couche de machine virtuelle utilisée pour exécuter certaines portions du code.

Une reconstruction haut niveau du pipeline VM permet d’identifier plusieurs étapes importantes.

### Entrée dans la VM

L’entrée dans la VM commence par une séquence de ce type :

```asm
call    GetHandler
jmp     rax
```

La fonction `GetHandler` utilise une technique d’overlapping d’instructions via un `jmp 0x1` :

```asm
jmp     GetHandler+1
```

Pour lire correctement le code, il suffit de supprimer la définition de l’instruction initiale, puis de redéfinir le code un octet après `0xEB`. On découvre alors un saut indirect :

```asm
GetHandler db 0EBh
push    rax
lea     rax, cs:123h
lea     rax, [rax-456h]
jmp     rax
```

Comme on peut l’observer, l’adresse de saut est calculée dynamiquement, puis utilisée via un saut indirect (`jmp rax`). Ce saut ramène à l’entrée de la VM, où le contexte d’exécution est sauvegardé avant d’être transféré vers le système de dispatch.

La sauvegarde inclut notamment :

- les EFLAGS ;
- les registres généraux ;
- le delta de l’image base.

```asm
pushfq
lea     rsp, [rsp-218h]
mov     rax, [rsp+218h]
mov     [rsp+1C8h], rax
inc     al
mov     rax, [rsp+220h]
mov     [rsp+0B0h], rax
rcr     eax, cl
mov     [rsp+198h], rcx
ror     eax, cl
mov     [rsp+50h], rdx
neg     al
mov     [rsp+190h], rbx
rcr     cl, 1
stc
mov     [rsp+158h], rbp
sal     dl, 9Fh
dec     edx
rcl     ecx, cl
add     al, 44h ; 'D'
ror     eax, cl
mov     [rsp+200h], rsi
xor     edx, r10d
mov     [rsp+110h], rdi
rol     cl, 0A4h
sar     edx, cl
mov     [rsp+140h], r8
mov     [rsp+1D8h], r9
ror     edx, 1
mov     al, al
mov     [rsp+1D0h], r10
```

À première vue, cette séquence peut paraître dense, mais la majorité des instructions sont du junk code. Une fois nettoyée, la logique utile ressemble plutôt à ceci :

```asm
pushfq
lea     rsp, [rsp-218h] ; Shadow space

mov     rax, [rsp+218h] ; EFLAGS
mov     [rsp+1C8h], rax ; EFLAGS

mov     rax, [rsp+220h] ; RAX sauvegardé par GetHandler
mov     [rsp+0B0h], rax ; RAX sauvegardé par GetHandler

mov     [rsp+198h], rcx ; RCX
mov     [rsp+50h], rdx  ; RDX

[...]

lea     rcx, __ImageBase ; Image base courante
mov     r9, rcx
mov     r8, 180000000h   ; Preferred image base
sub     r9, r8
mov     [rsp+100h], r9   ; Image delta

jmp     HiddenMov1
```

---

### Résolution des handlers

Une routine de résolution calcule la prochaine adresse d’exécution à partir de la return address associée au code précédant l’entrée dans la VM.

```asm
push    r15
push    r14
push    r13
push    r12
push    rsi
push    rdi
push    rbp
push    rbx
sub     rsp, 268h
lea     r12, [rsp+2A8h]
mov     rax, r12
shl     rax, 8
neg     rax
add     rax, rsp
add     rax, 2A8h
mov     r8, r12
not     r8
mov     rdx, r8
mov     r14, r8
shl     rdx, 8
sub     rax, rdx
mov     rbx, [rsp+370h]
mov     rdx, r12
and     rdx, rbx
and     r8, rbx
mov     r9, r8
not     r9
not     rbx
mov     r10, r12
and     r10, rbx
imul    r11, r10, 0FFFFFFFFFFFFFE67h
not     r10
add     r11, r9
and     r9, r10
imul    rsi, r9, 0FFFFFFFFFFFFFF50h
sub     rsi, r8
add     rsi, rdx
not     r9
imul    rdx, r9, 0FFFFFFFFFFFFFF51h

[...]

add     rsp, 268h
pop     rbx
pop     rbp
pop     rdi
pop     rsi
pop     r12
pop     r13
pop     r14
pop     r15
jmp     rax
```

Sans surprise, le calcul de l’adresse du prochain handler est masqué derrière des opérations de type MBA (*Mixed Boolean-Arithmetic*), ce qui rend l’analyse statique extrêmement difficile.

Pour isoler la partie utile, j’ai utilisé le debugger Bochs et placé un hardware breakpoint en lecture/écriture sur l’adresse de retour présente sur la stack. Cela m’a permis d’identifier l’instruction récupérant la valeur intéressante :

```asm
[...]

mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
imul    eax, r14d, 0D7B53958h
mov     r8, [rsp+rax+2A8h]      ; rax = 0x228

[...]
```

Quelques calculs permettent de comprendre l’offset :

```text
VM_Entry:
rsp -= 0x218

VM_GetHandler:
rsp -= 0x40  ; 0x8 * 0x8
rsp -= 0x268

0x40 + 0x268 = 0x2A8
```

Dans l’instruction suivante :

```asm
mov r8, [rsp+rax+2A8h]
```

- `0x2A8` correspond à la frame courante ;
- `0x228` correspond à l’emplacement de la return address dans la frame précédente (`VM_Entry`).

La logique peut être résumée ainsi :

```asm
; r10, r11, rsi : valeurs intermédiaires dépendantes du contexte
; elles n’impactent pas le résultat final

; Bloc logique obfusqué :
; r8  = x
; r14 = ~x
; avec x = r10 xor r11 xor rsi

[...]

mov     rdx, 2D3BCB619ECDC1B1h ; C

imul    r8, rdx                ; r8  = x*C
imul    r14, rdx               ; r14 = ~x*C
add     r14, r8                ; r14 = (x + ~x)*C = -C mod 2^64
                               ; r14 = 0xD2C4349E61323E4F

[...]

imul    eax, r14d, 0D7B53958h  ; eax = 0x61323E4F * 0xD7B53958 mod 2^32

rax = 0x0000000000000228
```

Voici une version grossièrement simplifiée d’une partie de cette fonction :

```asm
push    r15
push    r14
push    r13
push    r12
push    rsi
push    rdi
push    rbp
push    rbx
sub     rsp, 268h

[...]

mov     r8, [rsp+04d0h]
add     r8, ...
mov     rax, r8

[...]

add     rsp, 268h
pop     rbx
pop     rbp
pop     rdi
pop     rsi
pop     r12
pop     r13
pop     r14
pop     r15
jmp     rax
```

Le code de cette routine contient environ 2 000 lignes d’opérations MBA. Il n’était donc pas réaliste de simplifier chaque expression manuellement.

J’ai développé un outil permettant de générer des traces et de simplifier certaines opérations afin d’obtenir un code plus lisible. Pour cette phase, l’IA m’a été utile pour comprendre et formaliser certains enchaînements logiques.

| Avant | Après |
|---|---|
| ![Avant](images/image1.png) | ![Après](images/image2.png) |

À partir de l’adresse de retour et de l’image base, le handler calcule une clé 32 bits utilisée pour alimenter plusieurs hachages FNV-1/FNV-1a. Ces hachages servent à sélectionner dynamiquement des entrées dans deux tables situées en mémoire.

Une première valeur indexe une table intermédiaire. Une seconde étape combine ensuite un hachage conditionnel avec le signe de la valeur lue afin de déterminer l’entrée finale à récupérer.

En parallèle, une constante dérivée de la clé est recalculée par cinq tours successifs de FNV-1a sur une représentation de l’état courant. La cible finale du saut est obtenue en XORant cette constante avec la valeur issue de la table, puis en ajoutant l’image base.

Le résultat correspond donc à la reconstruction déterministe de l’adresse de destination du `jmp rax` final exécuté par le dispatcher.

Une fois cette étape terminée, j’ai développé un outil basé sur Zydis permettant de transformer les instructions en représentation intermédiaire sous forme d’objets C++. Cette représentation permet d’appliquer différentes passes de transformation sur les instructions récupérées, afin d’améliorer significativement la lisibilité du code obfusqué et de rétablir un flot de contrôle plus proche de la réalité, sans les dispatchers.

Pour des raisons évidentes, cet outil ne sera pas partagé.

---

## Observations générales

Dans les prochaines sections, je décris plusieurs mécanismes observés au cours de l’analyse. Je ne fournis pas de code permettant de les contourner, uniquement des descriptions aussi proches que possible de ma compréhension actuelle.

Il est possible que certaines parties soient simplifiées ou imparfaites, car tout le code n’a pas été entièrement nettoyé. Si vous repérez une erreur ou une interprétation discutable, les retours sont les bienvenus.

---

## Capture d’écran

Avant d’effectuer une capture, une fonction vérifie le focus, le foreground window ainsi que la cohérence du processus cible. Elle évalue également la présence d’overlays, non pas de manière strictement binaire, mais via un calcul de recouvrement spatial avec un seuil observé autour de 81 %.

Le pipeline intègre aussi une correction du DPI scaling à partir des informations réelles du moniteur (`GetMonitorInfoW`, `EnumDisplaySettingsW`). Cela permet de recalculer un facteur d’échelle cohérent entre la résolution logique de la fenêtre et la résolution physique de l’affichage.

L’ensemble des dépendances est résolu dynamiquement à l’exécution. La logique ressemble à un `GetProcAddress` inliné, combiné à des pointeurs encodés, ce qui réduit la surface d’analyse statique.

La capture elle-même repose sur des primitives GDI classiques. Les données sont ensuite transférées dans un buffer alloué via `VirtualAlloc`, isolant la sortie du flux graphique standard pour un traitement ultérieur.

```c
if (*statusCode == 0)
{
    INT32 overlayInfo[1] = {0};
    if (!IsTargetWindowCoveredByAllowedOverlay(ctx->unk_58, ctx->GetWindowRect, ctx->GetWindowLongStyle, ctx->GetFocusOrForeground_0, ctx->GetFocusOrForeground_1, ctx->src_x, overlayInfo))
    {
        *statusInfo = overlayInfo[0];
        *statusCode = 30;
    }
}

if (*statusCode == 0)
{
    if (!ctx->BitBlt(memDC, 0, 0, width, height, ctx->captured_pixels, srcX, srcY, 0xCC0020))
    {
        *statusCode = 21;
    }
}
```

J’ai réussi à placer un hook de test permettant de substituer l’image capturée par une autre image. Cette expérimentation a probablement été détectée : quelques jours plus tard, j’ai reçu un HWID ban.

---

## Timing checks

La détection repose principalement sur la mesure du temps d’exécution via `RDTSC`, afin d’identifier des comportements anormaux liés à des hooks, de l’instrumentation ou de l’exécution virtualisée.

La fonction parcourt la mémoire par pages pour rechercher des instructions `RET` (`0xC3`) et évalue leur comportement en fonction de leur coût d’exécution. Ces candidats sont ensuite filtrés à l’aide de seuils de timing et de règles heuristiques.

Une phase de validation complémentaire croise ces résultats avec des informations issues de callbacks et de structures internes afin de confirmer ou d’infirmer l’anomalie.

En cas de détection, un événement de sécurité est généré ou un état global est mis à jour pour signaler une compromission potentielle.

---

## HWID

Une routine cherche à récupérer un identifiant matériel en s’appuyant sur `d3d9.dll` et l’API Direct3D.

Elle appelle `Direct3DCreate9` afin de récupérer une instance Direct3D, puis extrait les informations de l’adaptateur graphique via `GetAdapterIdentifier`, notamment le `DeviceIdentifier`.

Je n’ai pas réussi à déterminer avec certitude l’objectif exact de cette routine dans le pipeline global. Elle semble toutefois probablement liée à la génération d’un identifiant matériel (HWID) basé sur les propriétés de la carte graphique. Une autre hypothèse serait une utilisation dans le cadre de la détection de configurations spécifiques, par exemple certains setups DMA, mais je ne peux pas l’affirmer avec certitude.

---

## Stack walking

Le code met en place une logique de validation et de télémétrie autour d’un appel sensible. Cette logique combine contrôle d’intégrité du point d’appel, classification du module appelant et résolution de l’adresse de retour réelle par stack walking.

La fonction commence par vérifier si l’appel provient d’une zone mémoire explicitement autorisée, en comparant l’adresse de retour (`retaddr`) à des plages valides connues. Si ce n’est pas le cas, elle entre dans un chemin d’analyse approfondie :

```c
if (v27 < retaddr && v27 + 128 > retaddr)
{
    Report::Write(...);
    return STATUS_ACCESS_DENIED;
}
```

Ensuite, elle extrait et normalise une identité de l’appelant, comme un nom d’image ou un chemin, puis calcule un hash DJB2 afin de le comparer à une whitelist interne :

```c
hash = 5381;
for (...)
{
    hash = char + 33 * hash;
}

if (hash == knownHashTable[i])
{
    allowed = 1;
}
```

Si le hash n’est pas reconnu, la fonction reconstruit l’adresse appelante réelle en déroulant la stack via un mécanisme basé sur `RtlVirtualUnwind` et `RtlLookupFunctionEntry` :

```c
addr = StackWalkingUntilValidAddress(ctx, &runtimeFunctions, 6);
```

L’adresse obtenue est ensuite validée en vérifiant qu’elle appartient à une région mémoire légitime, notamment via `NtQueryVirtualMemory` :

```c
NtQueryVirtualMemory(-1, addr, MemoryBasicInformation, &mbi, ...);

if ((mbi.Type & MEM_IMAGE) == 0)
{
    // anomalie
}
```

Selon le résultat de ces vérifications — adresse inconnue, mémoire non image, module suspect — la fonction génère des événements de sécurité structurés :

```c
Report::Write(Report, &reportBuffer);
```

Enfin, après l’exécution de la fonction cible, une seconde phase d’inspection est appliquée au module retourné : adresse base, contenu mémoire et identité. Cela permet de détecter des modules non whitelistés ou injectés :

```c
if (!CheckKnownImageName(imagePath))
{
    Report::Write(...);
}
```

Cette double vérification, avant et après exécution, permet de détecter des appels provenant de code injecté, de modules non autorisés ou de contextes d’exécution anormaux, tout en produisant un reporting détaillé.

Une autre fonction parcourt la stack en dépilant le contexte d’exécution à l’aide de `RtlVirtualUnwind` et `RtlLookupFunctionEntry`, afin de remonter les frames une par une :

```c
RtlVirtualUnwind(0, imageBase, context->Rip, functionEntry, context, &handlerData, &establisherFrame, NULL);
```

À chaque itération, elle récupère l’adresse de retour courante (`context->Rip`) et vérifie si celle-ci se situe en dehors d’une plage mémoire considérée comme interne ou instrumentée :

```c
if (rip < moduleStart || rip >= moduleEnd)
{
    return rip;
}
```

Si l’adresse appartient encore à une zone interne, elle continue le stack walking en résolvant les métadonnées de la fonction suivante :

```c
functionEntry = RtlLookupFunctionEntry(rip, &imageBase, NULL);
```

Ce processus est répété jusqu’à atteindre une adresse valide ou jusqu’à épuisement de la profondeur maximale autorisée.

Si le déroulage échoue, par exemple en raison d’une absence de métadonnées unwind ou d’un contexte invalide, la fonction effectue un fallback en lisant directement l’adresse de retour brute depuis la pile :

```c
fallback = *(UINT64*)(context->Rsp);
```

Elle retourne alors soit la première adresse jugée externe et fiable, soit cette valeur de secours si aucune résolution correcte n’a été possible.

J’ai observé que plusieurs modules légitimes pouvaient être reportés, notamment certains liés à la gestion du rétroéclairage de périphériques.

---

## `NtCurrentPeb()->KernelCallbackTable`

Cette routine parcourt la table des callbacks noyau accessible via le PEB (`KernelCallbackTable`) afin de détecter des entrées potentiellement détournées ou suspectes.

Pour chaque callback valide, elle vérifie d’abord si l’adresse pointe en dehors d’une plage mémoire attendue, probablement celle de `user32` ou d’un autre module légitime. Si c’est le cas, l’entrée est signalée comme suspecte.

Ensuite, elle inspecte le premier opcode de la fonction ciblée afin de détecter un éventuel saut ou appel indirect typique d’un hook. Dans le cas observé, la logique vérifie notamment la présence d’un `CALL rel32` (`0xE8`) :

```c
if ((*callback & 0xFE) == 0xE8)
{
    *isHook = 1;
    *resolved = callback + *(callback + 1) + 5;
}
```

Dans ce cas, la routine résout dynamiquement la véritable cible et la retourne comme adresse effective.

---

## Gestion des exceptions

Cette fonction encapsule et surveille l’appel à `__C_specific_handler` en ajoutant une logique de détection avant de déléguer au handler réel.

Dans un premier temps, elle inspecte l’adresse associée au contexte d’exception et vérifie si elle tombe dans certaines plages mémoire surveillées. Si c’est le cas, elle envoie un report :

```c
if (ip >= rangeStart && ip < rangeEnd)
{
    reportBuffer.type = 7;
    reportBuffer.data[0] = ip - moduleBase;
    reportBuffer.data[1] = *a1;
    Report::Write(Report, &reportBuffer);
}
```

Dans un second temps, la fonction résout dynamiquement l’adresse de `__C_specific_handler`, puis l’appelle directement :

```c
handler = InlinedGetProcAddress(moduleBase, "__C_specific_handler");
if (handler != NULL)
{
    return handler(a1, a2, a3, a4);
}
```

En pratique, cette fonction agit comme un wrapper de surveillance autour du handler SEH standard. Elle journalise certains contextes d’exception jugés sensibles, puis transfère l’exécution au véritable `__C_specific_handler` afin de conserver le comportement normal du runtime tout en ajoutant une couche de détection.

Ce mécanisme pourrait également servir à mettre en place des honeypots internes, par exemple en instrumentant certaines zones ou callbacks afin de détecter et tracer des interactions anormales. ;)

---

## Conclusion

Javelin repose sur plusieurs couches complémentaires : obfuscation, virtualisation, résolution dynamique, checks runtime et télémétrie. Ces mécanismes compliquent clairement l’analyse et augmentent fortement le coût d’entrée.

Cette approche est efficace pour éliminer la majorité des acteurs peu expérimentés et ralentir les analyses opportunistes. Pour autant, la protection n’est pas insurmontable. Rien ici n’est incompréhensible en soi ; avec suffisamment de temps, de méthode et de motivation, il reste possible de comprendre progressivement le système.

En pratique, ce type de protection ne rend pas l’analyse impossible. Il la rend simplement plus longue, plus coûteuse et plus exigeante.

Je ne peux pas quantifier précisément le temps passé sur cette analyse, car je l’ai menée en dehors de mon travail, quelques heures le soir et certains week-ends. Ce que je peux dire, en revanche, c’est que j’ai commencé à analyser Javelin dès la bêta.

J’espère que ce write-up vous aura intéressés. Si certaines interprétations vous semblent inexactes ou méritent d’être précisées, les retours techniques sont les bienvenus.