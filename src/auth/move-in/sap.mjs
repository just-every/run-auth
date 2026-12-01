const emailSlots = [0, 1, 2].map(index => `emails[${index}]`);
const department = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department';

// SAP Identity Authentication's Export Users CSV uses flattened SCIM attributes.
export const sapCsv = {
 system: 'sap',
 format: 'csv',
 label: 'SAP Cloud Identity Services Export Users (CSV)',
 detect: headers => ['active', 'userName', 'emails[0].value'].every(column => headers.includes(column)),
 columns: [
  'id', 'active', 'displayName', 'name.formatted', 'name.givenName', 'name.familyName', department,
  ...emailSlots.flatMap(slot => [`${slot}.value`, `${slot}.primary`]),
 ],
 map(row) {
  const primary = emailSlots.find(slot => row[`${slot}.primary`]?.trim().toLowerCase() === 'true');
  const active = row.active.trim().toLowerCase();
  const name = [row['name.givenName'], row['name.familyName']].map(part => part?.trim()).filter(Boolean).join(' ');
  const context = row[department]?.trim();
  return {
   sourceId: row.id,
   email: row[`${primary ?? emailSlots[0]}.value`],
   name: row.displayName?.trim() || row['name.formatted']?.trim() || name,
   disabled: active === 'false' ? true : active === 'true' ? false : null,
   groups: context ? [`Department ${context}`] : [],
  };
 },
};
