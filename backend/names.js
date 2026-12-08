// Person-name knowledge for the PERSON detector: first-name lists (Greek script,
// Greeklish and international), Greek inflection, and surname shapes.
// Lists hold only first names; a surname is recognised by what precedes it (a first name
// or a cue such as "Mr") or by its shape (-opoulos, -idis, -wski...).

// Lowercase, no accents, final sigma folded: "Γιώργος" -> "γιωργοσ", "Müller" -> "muller".
export const norm = (w) => w.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase().replace(/ς/g, "σ").replace(/[’']s$/, "");

const GREEK_SCRIPT = `Γιώργος Γεώργιος Νίκος Νικόλαος Κώστας Κωνσταντίνος Δημήτρης Δημήτριος Γιάννης Ιωάννης Παναγιώτης
Βασίλης Βασίλειος Χρήστος Χρίστος Αθανάσιος Θανάσης Μιχάλης Μιχαήλ Ευάγγελος Βαγγέλης Σπύρος Σπυρίδων Αντώνης Αντώνιος
Ανδρέας Πέτρος Παύλος Στέλιος Στυλιανός Θοδωρής Θεόδωρος Μανώλης Εμμανουήλ Αλέξανδρος Αλέξης Άγγελος Ηλίας Σταύρος
Λευτέρης Ελευθέριος Τάσος Αναστάσιος Απόστολος Φώτης Μάρκος Λάμπρος Χαράλαμπος Μπάμπης Θωμάς Στέφανος Αριστοτέλης
Γρηγόρης Γρηγόριος Πάνος Ηρακλής Σωτήρης Τάκης Λουκάς Φίλιππος Ορέστης Μάριος Διονύσης Ζήσης Κυριάκος Νεκτάριος
Πρόδρομος Τιμόθεος Χαρίλαος Αχιλλέας Οδυσσέας Περικλής Σάκης Μάκης Μιλτιάδης Σωκράτης Ευθύμιος Θύμιος Ζαχαρίας
Παντελής Ραφαήλ Σίμος Τηλέμαχος Χάρης Λεωνίδας Κλεάνθης Ιάσονας Γεράσιμος Μαρίνος Νίκανδρος Ανέστης Μηνάς
Μαρία Ελένη Αικατερίνη Κατερίνα Βασιλική Βάσω Σοφία Αγγελική Γεωργία Δήμητρα Κωνσταντίνα Ευαγγελία Ειρήνη Παναγιώτα
Χριστίνα Αναστασία Ιωάννα Δέσποινα Ευτυχία Φωτεινή Χρυσούλα Αλεξάνδρα Νικολέτα Αντωνία Παρασκευή Βούλα Ζωή Θεοδώρα
Σταυρούλα Ευγενία Άννα Μαργαρίτα Αφροδίτη Στέλλα Τασούλα Νίκη Ελπίδα Δανάη Μυρτώ Ναταλία Ραφαέλα Κλεοπάτρα Πηνελόπη
Ξανθή Χαρά Μαίρη Λίνα Ιφιγένεια Ανθή Όλγα Ευδοκία Βαρβάρα Ροδάνθη Σεβαστή Εύα Ηλέκτρα Αριάδνη Ευανθία Μελίνα Τζένη
Κική Λένα Ρένα Έφη Ντόρα Ματίνα Ευφροσύνη Καλλιόπη Πολυξένη Ουρανία Θεοπίστη Σταματία Αργυρώ Χρυσάνθη Ασπασία`;

const GREEKLISH = `giorgos georgios yiorgos nikos nikolaos kostas costas konstantinos dimitris dimitrios dimitra giannis yannis
ioannis panagiotis panos vasilis vasileios christos thanasis athanasios michalis vangelis evangelos spyros spiros
antonis andreas petros pavlos stelios stylianos thodoris theodoros manolis alexandros alexis angelos ilias stavros
lefteris eleftherios tasos anastasios apostolos fotis lambros babis charalambos haris xaris stefanos grigoris sotiris
takis loukas filippos orestis marios dionysis kyriakos nektarios achilleas odysseas sakis makis miltiadis sokratis
efthymios zacharias pantelis telemachos leonidas iasonas gerasimos marinos
maria eleni aikaterini katerina vasiliki vaso sofia angeliki georgia konstantina evangelia eirini irini panagiota
christina anastasia ioanna despoina despina eftychia foteini fotini chrysoula alexandra nikoleta antonia paraskevi
voula zoi theodora stavroula evgenia margarita afroditi stella niki elpida danai myrto natalia penelope xanthi olga
varvara ilektra ariadni melina efi kiki matina kalliopi polyxeni ourania stamatia argyro aspasia`;

const INTERNATIONAL = `james john robert michael william david richard joseph thomas charles christopher daniel matthew
anthony donald steven paul andrew joshua kenneth kevin brian george timothy ronald edward jason jeffrey ryan jacob
gary nicholas eric jonathan stephen larry justin scott brandon benjamin samuel gregory alexander patrick raymond jack
dennis jerry tyler aaron jose adam nathan henry zachary douglas peter kyle noah ethan jeremy walter keith terry sean
gerald carl harold dylan arthur lawrence jesse bryan billy bruce gabriel joe logan alan juan albert willie elijah
wayne randy vincent mason roy ralph bobby russell bradley philip eugene oliver liam lucas leo luca marco mario luigi
giuseppe francesco alessandro lorenzo matteo giovanni hans klaus jurgen stefan wolfgang markus pierre jean jacques
louis francois nicolas antoine julien carlos miguel javier pablo diego alejandro fernando sergio luis pedro ahmed
mohammed mohamed muhammad ali omar hassan ivan dmitri sergei vladimir igor piotr tomasz krzysztof lars erik sven
nick tom mike steve dave chris tony jim bob ben sam alex andy rob ted fred greg jeff matt tim jon emil viktor victor
mary patricia jennifer linda elizabeth barbara susan jessica sarah karen nancy lisa betty margaret sandra ashley
kimberly emily donna michelle dorothy carol amanda melissa deborah stephanie rebecca sharon laura cynthia kathleen
amy shirley angela helen anna brenda pamela nicole emma samantha katherine christine debra rachel catherine carolyn
janet maria heather diane julie joyce kelly christina lauren joan evelyn olivia judith megan cheryl martha andrea
frances hannah jacqueline ann gloria kathryn alice teresa sara janice doris madison beverly denise marilyn danielle
abigail brittany diana natalie sophia sophie isabella charlotte mia chloe ella lucy anne marie claire camille
isabelle giulia francesca chiara anja ingrid astrid katarzyna agnieszka elena irina svetlana natasha fatima aisha
priya kate jane jenny katie liz beth meg nina tina vera wendy`;

// Words that are names but far more often something else (or a product, a place, a language).
const NOT_NAMES = new Set(`will mark bill may june april august grace hope faith joy rose art pat sue rich chase don guy ray frank
penny dawn summer autumn amber crystal ruby jade max julia ada claude alexa siri cortana jordan austin paris florence
sydney virginia carolina lincoln washington chelsea dallas houston phoenix victoria angeles ivy holly iris lily daisy
violet olive ginger sandy rusty dusty buck christian roger athina αθηνα αθηνασ jasmine sky river costa nike marine
λενε χαρη ηλιοσ ηλιο ηλιου φωτο φωτα pane maki`.split(/\s+/));

const GREEK_ENDINGS = ["ου", "οσ", "ησ", "ασ", "εσ", "ων", "ο", "η", "α", "ε", "ι"];
const LATIN_ENDINGS = ["ou", "os", "is", "as", "es", "o", "i", "a", "e", "h"];
const isGreek = (w) => /[\u0370-\u03ff]/.test(w);

// Crude stem, used only to match other forms of a name already found in the same text.
export function stemOf(n) {
  const endings = isGreek(n) ? GREEK_ENDINGS : LATIN_ENDINGS;
  for (const e of endings) if (n.length - e.length >= 3 && n.endsWith(e)) return n.slice(0, -e.length);
  return n;
}

// Greek names decline: Γιώργος, Γιώργο, Γιώργου, Γιώργε; Μαρία, Μαρίας. Generate the real forms
// instead of matching stems, so "Τάσος" never matches "τάση" (tension).
const DECLENSION = [["οσ", ["ο", "ου", "ε"]], ["ησ", ["η"]], ["ασ", ["α"]], ["α", ["ασ"]], ["η", ["ησ"]], ["ω", ["ωσ"]],
  ["os", ["o", "ou", "e"]], ["is", ["i"]], ["as", ["a"]], ["a", ["as"]], ["i", ["is"]]];
function forms(n) {
  const out = [n];
  for (const [end, alts] of DECLENSION) if (n.endsWith(end)) { for (const a of alts) out.push(n.slice(0, -end.length) + a); break; }
  return out;
}

const words = (s) => s.split(/\s+/).filter(Boolean).map(norm);
const GREEK_ORIGIN = new Set([...words(GREEK_SCRIPT), ...words(GREEKLISH)].flatMap(forms).filter((w) => !NOT_NAMES.has(w)));
const EXACT = new Set([...GREEK_ORIGIN, ...words(INTERNATIONAL).filter((w) => !NOT_NAMES.has(w))]);

// "first" | "greek-first" | null.  Greek-origin names are distinctive enough to count even in lowercase.
export function firstName(word) {
  const n = norm(word);
  if (!EXACT.has(n)) return null;
  return GREEK_ORIGIN.has(n) ? "greek-first" : "first";
}

const COMMON_SURNAMES = new Set(`smith johnson williams brown jones miller davis wilson taylor anderson thomas moore martin
jackson white harris clark lewis walker hall young king wright scott green baker adams nelson hill campbell mitchell
roberts carter phillips evans turner parker collins edwards stewart morris murphy cook rogers morgan cooper peterson
reed bailey bell kelly howard ward cox watson brooks wood bennett gray hughes price sanders myers ross foster connor
garcia rodriguez martinez hernandez lopez gonzalez perez sanchez ramirez torres flores rivera gomez diaz muller
schmidt schneider fischer weber meyer wagner becker schulz hoffmann rossi russo ferrari esposito bianchi romano
colombo dubois bernard durand leroy moreau kowalski nowak ivanov smirnov petrov`.split(/\s+/));

// Distinctive surname endings: enough on their own ("Papadopoulos said...").
const STRONG = /(?:opoulos|opoulou|opoulo|poulos|poulou|idis|idou|iadis|akis|akou|oglou|wicz|wski|wska|enko|ovich|evich|οπουλοσ|οπουλου|οπουλο|ιδησ|ιδου|ιαδησ|ακησ|ακου|ογλου)$/;
// Weaker endings: a surname only right after another name-like word ("Babis Georgiou").
const WEAK = /(?:iou|ou|elis|ellis|ski|ska|ova|escu|ez|sson|sen|stein|berg|mann|ιου|ελησ|ακη|ιδη|οπουλε)$/;

export function surnameShape(word) {
  const n = norm(word);
  if (n.length < 4) return null;
  if (STRONG.test(n)) return "strong";
  if (WEAK.test(n)) return "weak";
  return null;
}
export const isCommonSurname = (word) => COMMON_SURNAMES.has(norm(word));

// Capitalised words that are never part of a name (days, months, titles of things).
export const NOT_SURNAME = new Set(`monday tuesday wednesday thursday friday saturday sunday january february march
april may june july august september october november december team department dept office group inc ltd corp sa
llc gmbh plc street str avenue ave road bank hotel university school hospital ministry company please thanks thank
hello hi dear regards best kind cheers ιανουαριου φεβρουαριου μαρτιου απριλιου μαιου ιουνιου ιουλιου
αυγουστου σεπτεμβριου οκτωβριου νοεμβριου δεκεμβριου υπουργειου πανεπιστημιου νοσοκομειου γραφειου δημου δευτερα τριτη τεταρτη πεμπτη παρασκευη σαββατο κυριακη ιανουαριοσ
φεβρουαριοσ μαρτιοσ απριλιοσ μαιοσ ιουνιοσ ιουλιοσ αυγουστοσ σεπτεμβριοσ οκτωβριοσ νοεμβριοσ δεκεμβριοσ`.split(/\s+/));

// The words of a found name, reduced so other forms match: "Γιώργο Παπαδόπουλο" and
// "Γιώργος Παπαδόπουλος" give the same keys. Used to redact later mentions ("Georgiou said...").
const keyOf = (w) => { const n = norm(w); const s = stemOf(n); return s.length >= 4 ? s : n; };
export function nameKeys(raw) {
  return new Set(raw.split(/[\s-]+/).filter((w) => norm(w).length >= 3 && !PARTICLES.has(norm(w))).map(keyOf));
}
export const matchesKeys = (word, keys) => norm(word).length >= 3 && keys.has(keyOf(word));
export const PARTICLES = new Set("van von de der den del della da di du la le ter bin al dos das".split(" "));
