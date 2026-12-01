const department = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department';
const emailValue = /^emails\[(0|[1-9]\d*)\]\.value$/;

// SAP Identity Authentication's Export Users CSV uses flattened SCIM attributes.
export const sapCsv = {
 system: 'sap',
 format: 'csv',
 label: 'SAP Cloud Identity Services Export Users (CSV)',
 detect: headers => ['active', 'userName', 'emails[0].value'].every(column => headers.includes(column)),
 columns(headers) {
  const emails = headers.filter(column => emailValue.test(column));
  return [
   'id', 'active', 'displayName', 'name.formatted', 'name.givenName', 'name.familyName', department,
   ...emails.flatMap(column => [column, column.replace(/\.value$/, '.primary')]),
  ];
 },
 map(row) {
  const emailColumns = Object.keys(row).filter(column => emailValue.test(column) && row[column].trim());
  emailColumns.sort((left, right) => Number(left.match(emailValue)[1]) - Number(right.match(emailValue)[1]));
  const primary = emailColumns.find(column => row[column.replace(/\.value$/, '.primary')]?.trim().toLowerCase() === 'true');
  const active = row.active.trim().toLowerCase();
  const name = [row['name.givenName'], row['name.familyName']].map(part => part?.trim()).filter(Boolean).join(' ');
  const context = row[department]?.trim();
  return {
   sourceId: row.id,
   email: row[primary ?? emailColumns[0]],
   name: row.displayName?.trim() || row['name.formatted']?.trim() || name,
   disabled: active === 'false' ? true : active === 'true' ? false : null,
   groups: context ? [`Department ${context}`] : [],
  };
 },
};
