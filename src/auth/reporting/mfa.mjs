export const MFA_REPORT = 'mfa-enrollment';
export const MFA_COLUMNS = ['mfaCompliant','factorTypes','factors','passwordOnly','policy'];
export const PERSON_COLUMNS = ['personId','email','name','workerType','department','status'];
export const unknown = 'unknown';
export const iso = value => value === null || value === undefined ? unknown : new Date(value).toISOString();

export function personColumns(state, person) {
 const fields = state.dir.values(person);
 return {personId: person.id, email: person.email, name: fields.name ?? person.name,
  workerType: fields.kind, department: fields.department ?? unknown, status: person.state};
}

export function mfaRows(state, people, keys) {
 const factorsByPerson = new Map();
 for (const key of keys) {
  if (!factorsByPerson.has(key.person_id)) factorsByPerson.set(key.person_id, []);
  factorsByPerson.get(key.person_id).push({type:'passkey', enrolledAt:iso(key.created_at), lastUsedAt:iso(key.last_used_at)});
 }
 return people.map(person => {
  const factors = factorsByPerson.get(person.id) ?? [];
  return {...personColumns(state, person), mfaCompliant: factors.length ? unknown : false,
   factorTypes: factors.length ? ['passkey'] : [], factors, passwordOnly: unknown,
   policy: 'Factor enrollment observed; employer MFA-policy qualification unknown'};
 });
}
