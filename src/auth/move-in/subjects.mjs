// Older invitation exports carry a bare subject but no Okta tenant. A collision
// with one of those bindings needs review even when the new address differs.
export const admittedSubjectsQuery=`SELECT r.source_id FROM auth_import_rows r JOIN auth_import_batches b ON b.id=r.batch_id
 JOIN oa_operators p ON p.id=r.person_id WHERE b.source_system=? AND r.status='admitted' AND r.source_id IS NOT NULL`;
export const workforceBindings="SELECT source_id FROM auth_person_sources WHERE source='directory' AND source_id GLOB 'okta:https://*:*'";
