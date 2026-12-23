// What page shows of an item. No keys here, no changes.

// Opened item: members as server and apps gave them, text where ciphertext was.
export interface Item {
    readonly id: string;
    readonly type: number;
    readonly name?: Text | null;
    readonly notes?: Text | null;
    readonly favorite?: boolean;
    readonly archivedDate?: string | null;
    readonly attachments?: readonly Attachment[] | null;
    readonly [member: string]: unknown;
}

// Something is stored here, cannot be opened.
export const UNREADABLE = Symbol("unreadable");
export type Text = string | typeof UNREADABLE;

export interface Attachment {
    readonly id: string;
    readonly fileName: Text;
    readonly sizeName: string;
}

// secret: hidden until asked. code: new each minute.
export type Kind = "text" | "secret" | "code" | "link";

export interface Fact {
    readonly label: string;
    readonly text: Text;
    readonly kind: Kind;
}

export interface Old {
    readonly text: Text;
    readonly until: string;
}

export interface Shown {
    readonly facts: readonly Fact[];
    readonly passkeys: readonly Text[];
    readonly old: readonly Old[];
}

export const isEmpty = ({ facts, passkeys, old }: Shown) => facts.length + passkeys.length + old.length === 0;

// Labels and order of known members. Several in one string: one line. Plus: closer still, joined by space.
type Rule = readonly [label: string, members: string, kind?: Kind, between?: string];
const RULES: readonly Rule[] = [
    ["Username", "login.username"],
    ["Password", "login.password", "secret"],
    ["One-time code", "login.totp", "code"],
    ["Website", "login.uris.uri", "link"],

    ["Name on card", "card.cardholderName"],
    ["Card number", "card.number", "secret"],
    ["Brand", "card.brand"],
    ["Expires", "card.expMonth card.expYear", "text", " / "],
    ["Security code", "card.code", "secret"],

    ["Name", "identity.title identity.firstName identity.middleName identity.lastName", "text", " "],
    ["Username", "identity.username"],
    ["Company", "identity.company"],
    ["Email", "identity.email"],
    ["Phone", "identity.phone"],
    ["Address", "identity.address1 identity.address2 identity.address3 identity.city+identity.state+identity.postalCode identity.country", "text", "\n"],
    ["Social security number", "identity.ssn", "secret"],
    ["Passport number", "identity.passportNumber", "secret"],
    ["License number", "identity.licenseNumber", "secret"],

    ["Private key", "sshKey.privateKey", "secret"],
    ["Public key", "sshKey.publicKey"],
    ["Fingerprint", "sshKey.fingerprint"],
    ["Fingerprint", "sshKey.keyFingerprint"],

    ["Bank", "bankAccount.bankName"],
    ["Name on account", "bankAccount.nameOnAccount"],
    ["Account type", "bankAccount.accountType"],
    ["Account number", "bankAccount.accountNumber", "secret"],
    ["Routing number", "bankAccount.routingNumber"],
    ["Branch number", "bankAccount.branchNumber"],
    ["IBAN", "bankAccount.iban", "secret"],
    ["SWIFT code", "bankAccount.swiftCode"],
    ["PIN", "bankAccount.pin", "secret"],
    ["Phone of the bank", "bankAccount.bankContactPhone"],

    ["Name", "driversLicense.firstName driversLicense.middleName driversLicense.lastName", "text", " "],
    ["License number", "driversLicense.licenseNumber", "secret"],
    ["Class", "driversLicense.licenseClass"],
    ["Date of birth", "driversLicense.dateOfBirth"],
    ["Issued by", "driversLicense.issuingState driversLicense.issuingCountry driversLicense.issuingAuthority", "text", ", "],
    ["Issued", "driversLicense.issueDate"],
    ["Expires", "driversLicense.expirationDate"],

    ["Name", "passport.givenName passport.surname", "text", " "],
    ["Passport number", "passport.passportNumber", "secret"],
    ["Type", "passport.passportType"],
    ["Date of birth", "passport.dateOfBirth"],
    ["Place of birth", "passport.birthPlace"],
    ["Sex", "passport.sex"],
    ["Nationality", "passport.nationality"],
    ["National ID number", "passport.nationalIdentificationNumber", "secret"],
    ["Issued by", "passport.issuingAuthority passport.issuingCountry", "text", ", "],
    ["Issued", "passport.issueDate"],
    ["Expires", "passport.expirationDate"],

    ["Notes", "notes"],
];

// Not content: about item itself, or how apps fill it in.
const ABOUT = [
    "id", "object", "type", "name", "key", "data", "organizationId", "folderId", "collectionIds", "revisionDate", "creationDate",
    "deletedDate", "archivedDate", "attachments", "attachmentDecryptionFailures", "permissions", "localData", "partialData",
    "login.uris.uriChecksum", "login.passwordRevisionDate",
];
export const isAbout = (path: string) => ABOUT.some((name) => path === name || path.startsWith(`${name}.`));

type Members = Record<string, unknown>;

const isObject = (value: unknown): value is Members => typeof value === "object" && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is Text => value === UNREADABLE || (typeof value === "string" && value !== "");
const isList = (value: unknown): value is readonly Members[] => Array.isArray(value) && value.every(isObject);

type Leaf = readonly [path: string, text: Text];

// Every text in a value, with path of names. List places have no name.
function* leaves(value: unknown, path = ""): Generator<Leaf> {
    if (isText(value)) yield [path, value];
    else if (Array.isArray(value)) for (const each of value) yield* leaves(each, path);
    else if (isObject(value)) for (const [name, each] of Object.entries(value)) yield* leaves(each, path ? `${path}.${name}` : name);
}

// Attachments aside: read one by one.
export const isDamaged = (item: Item) => [...leaves({ ...item, attachments: null })].some(([, text]) => text === UNREADABLE);

// "bankAccount.branchNumber": "Branch number".
const spoken = (path: string) => {
    const words = path.slice(path.lastIndexOf(".") + 1).replace(/([a-z\d])([A-Z])/g, "$1 $2").toLowerCase();
    return words.charAt(0).toUpperCase() + words.slice(1);
};

const joined = (texts: readonly Text[], between: string): Text => (texts.includes(UNREADABLE) ? UNREADABLE : texts.join(between));

// Secret? Nobody knows. So yes.
const unknown = ([path, text]: Leaf): Fact => ({ label: spoken(path), text, kind: "secret" });

// Texts under these names, and all others.
function split(thing: Members, ...names: readonly string[]): [Record<string, Text | undefined>, Fact[]] {
    const own = Object.fromEntries(Object.entries(thing).filter(([name, value]) => names.includes(name) && isText(value)));
    const others = Object.fromEntries(Object.entries(thing).filter(([name]) => !(name in own)));
    return [own as Record<string, Text>, [...leaves(others)].map(unknown)];
}

const FIELD = { hidden: 1, checkbox: 2, linked: 3 };

// User's own field, by its own name.
function custom(field: Members): Fact[] {
    const [{ name, value: text = "" }, more] = split(field, "name", "value");
    const { type } = field;
    const label = name === UNREADABLE || !name ? "Field" : name;
    if (name === UNREADABLE) more.push({ label: "Name of this field", text: UNREADABLE, kind: "text" });
    if (type === FIELD.linked && !text) return [{ label, text: "Linked to another field", kind: "text" }, ...more];
    if (type === FIELD.checkbox && (text === "true" || text === "false")) return [{ label, text: text === "true" ? "Yes" : "No", kind: "text" }, ...more];
    return [{ label, text, kind: type === FIELD.hidden ? "secret" : "text" }, ...more];
}

// Whose passkey, and where. Key works only in apps, stays out.
const passkey = (key: Members): Text => {
    const [{ rpName, rpId, userDisplayName, userName }] = split(key, "rpName", "rpId", "userDisplayName", "userName");
    const names: Text[] = [rpName ?? rpId, userDisplayName ?? userName].filter(isText);
    return names.length ? joined(names, ", ") : UNREADABLE;
};

// Total: every text of item lands in exactly one place here, known member or not, unless `isAbout`.
// item.test.ts checks this on items of every shape.
export function show(item: Item): Shown {
    const rest: Members = { ...item };
    // Takes out list of things. Any other shape stays, as unknown.
    const lift = (from: Members, member: string) => {
        const value = from[member];
        if (!isList(value)) return [];
        delete from[member];
        return value;
    };
    const fields = lift(rest, "fields");
    const history = lift(rest, "passwordHistory").map((old) => split(old, "password", "lastUsedDate"));
    const login = isObject(rest.login) ? (rest.login = { ...rest.login }) : {};
    const passkeys = lift(login as Members, "fido2Credentials");
    const left = [...leaves(rest)].filter(([path]) => !isAbout(path));

    const take = (member: string): Text[] => left.filter(([path]) => path === member).map(([, text]) => text);
    const known = RULES.flatMap(([label, members, kind = "text", between]): Fact[] => {
        if (between === undefined) return take(members).map((text) => ({ label, text, kind }));
        const parts = members.split(" ").map((part) => part.split("+").flatMap(take)).filter((texts) => texts.length > 0);
        return parts.length ? [{ label, text: joined(parts.map((texts) => joined(texts, " ")), between), kind }] : [];
    });
    const members = new Set(RULES.flatMap(([, members]) => members.split(/[ +]/)));
    const others = left.filter(([path]) => !members.has(path)).map(unknown);

    const notes = known.findIndex(({ label }) => label === "Notes");
    const [before, after] = notes < 0 ? [known, []] : [known.slice(0, notes), known.slice(notes)];
    return {
        facts: [...before, ...others, ...fields.flatMap(custom), ...history.flatMap(([, more]) => more), ...after],
        passkeys: passkeys.map(passkey),
        old: history.map(([{ password = UNREADABLE, lastUsedDate = "" }]) => ({ text: password, until: String(lastUsedDate) })),
    };
}
