// Name redaction and the other detectors. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { scan, redact, createRedactor } from "../detectors.js";

const R = (t, opts) => redact(t, opts).text;

test("redacts people's names in English, Greek and Greeklish", () => {
  const cases = [
    ["Write an email to John Smith about his overdue loan", "John Smith"],
    ["Can you summarize the performance review of Anna Kowalski?", "Anna Kowalski"],
    ["Patient Maria Lopez, 45, was diagnosed with diabetes", "Maria Lopez"],
    ["Γράψε ένα email στον Γιώργο Παπαδόπουλο για την πληρωμή", "Γιώργο Παπαδόπουλο"],
    ["Η πελάτισσα Ελένη Παπαδοπούλου ζήτησε επιστροφή χρημάτων", "Ελένη Παπαδοπούλου"],
    ["Ο κ. Παπαδόπουλος θέλει ραντεβού αύριο", "Παπαδόπουλος"],
    ["Dear Mr. Johnson, your contract is attached", "Johnson"],
    ["Draft a warning letter for employee Nikos Antoniou who was late", "Nikos Antoniou"],
    ["Contact Dr. Emily Watson regarding the MRI results", "Emily Watson"],
    ["Send the invoice to george papadopoulos tomorrow", "george papadopoulos"],
    ["Why can't I call my client babis kiriakidis on 6945678932", "babis kiriakidis"],
    ["Salary of Peter Müller is 85k", "Peter Müller"],
    ["My colleague Jean-Pierre Dubois needs access", "Jean-Pierre Dubois"],
    ["Ο Νίκος Αντωνίου από το λογιστήριο έστειλε το αρχείο", "Νίκος Αντωνίου"],
  ];
  for (const [text, name] of cases) {
    const out = R(text);
    assert.ok(!out.includes(name), `"${name}" leaked in: ${out}`);
    assert.match(out, /\[PERSON-1\]/, text);
  }
});

test("keeps the verb after a cue word: κ. Παπαδόπουλος θέλει", () => {
  assert.equal(R("Ο κ. Παπαδόπουλος θέλει ραντεβού"), "Ο κ. [PERSON-1] θέλει ραντεβού");
});

test("a name found once is redacted everywhere, with the same tag", () => {
  assert.equal(R("Our client Maria Georgiou is unhappy. Georgiou wants a refund."),
    "Our client [PERSON-1] is unhappy. [PERSON-1] wants a refund.");
  assert.equal(R("Email Maria Georgiou's lawyer"), "Email [PERSON-1]'s lawyer");
});

test("across the messages of one conversation", () => {
  const msgs = ["Our client Maria Karras is upset", "ok", "Write to Karras today"];
  const redactor = createRedactor(msgs.join("\n"));
  assert.deepEqual(msgs.map((m) => redactor(m).text), ["Our client [PERSON-1] is upset", "ok", "Write to [PERSON-1] today"]);
  // numbering continues after tags of earlier, already redacted turns
  assert.equal(createRedactor("[PERSON-1] said hi\nAsk Eleni")("Ask Eleni").text, "Ask [PERSON-2]");
});

test("different people never share a tag (short names too)", () => {
  assert.equal(R("Our client Maria Lopez called. Mr. Li called too."), "Our client [PERSON-1] called. Mr. [PERSON-2] called too.");
});

test("leaves ordinary text alone", () => {
  const benign = [
    "How do I set up Kubernetes on Ubuntu with Docker Compose?",
    "Summarise the Annual Report for the Board Meeting on Monday.",
    "What are good Business Ideas for a Marketing Plan in Los Angeles?",
    "Γράψε μια περίληψη για την αγορά ακινήτων στην Αθήνα.",
    "Λένε ότι η τάση της αγοράς είναι ανοδική.",
    "Our client base grew 20% this quarter, draft a LinkedIn post.",
    "What is the capital of Portugal? And of Costa Rica?",
    "Use Pandas and Matplotlib to plot the Sales Report data.",
    "Mark the overdue invoices and Will them to the team",
    "How do I write a loop in Julia or Ruby?",
    "5 ms latency on the Redis cluster, why?",
  ];
  for (const t of benign) assert.deepEqual(scan(t), [], t);
});

test("company names, admin terms and allowed terms", () => {
  assert.equal(R("Draft a reply to Globex Corp about the invoice"), "Draft a reply to [ORG-1] about the invoice");
  assert.equal(R("Summarise our contract with our client Acme SA"), "Summarise our contract with our client [CLIENT-1]");
  const policy = { sensitive_terms: { CLIENT: ["Contoso"], PROJECT: ["Project Falcon"] }, allowed_terms: ["Albert Einstein"] };
  assert.equal(R("Email contoso about Project Falcon", { policy }), "Email [CLIENT-1] about [PROJECT-1]");
  assert.equal(R("Explain Albert Einstein's theory", { policy }), "Explain Albert Einstein's theory");
});

test("checksummed IDs and secrets still work", () => {
  assert.equal(R("IBAN GR1601101250000000012300695"), "IBAN [IBAN-1]");
  assert.equal(R("card 4111 1111 1111 1111"), "card [CARD-1]");
  assert.match(R("key sk-proj-a8Kd93LmQz71XbVn20PqRs5TuWy4"), /\[SECRET-1\]/);
});

test("a large paste is scanned in linear time", () => {
  const para = "Our client Maria Georgiou met Nikos Antoniou and Dr. Emily Watson at Globex Corp about the invoice. ";
  const text = para.repeat(Math.ceil(400_000 / para.length));
  const t0 = Date.now();
  createRedactor(text)(text);
  assert.ok(Date.now() - t0 < 2000, `took ${Date.now() - t0} ms`);
});
