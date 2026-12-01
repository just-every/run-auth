// OneLogin Activity > Reports > User Details uses these column labels.
const idColumns = ['User Id', 'User ID'];
const required = ['Email', 'Status', 'State'];
const columns = [...idColumns, ...required, 'Full name', 'Full Name', 'First name', 'First Name', 'Last name', 'Last Name', 'Department'];
const disabledStatuses = ['suspended', 'inactive', 'suspended/inactive', 'unactivated', 'locked'];
const disabledStates = ['unapproved', 'rejected', 'unlicensed'];
const enabledStatuses = ['active', 'never invited', 'never logged in'];

export const oneLoginCsv = {
 system: 'onelogin',
 format: 'csv',
 label: 'OneLogin User Details report (CSV)',
 detect: headers => idColumns.some(column => headers.includes(column)) && required.every(column => headers.includes(column)),
 columns,
 map(row) {
  const status = row.Status.trim().toLowerCase();
  const state = row.State.trim().toLowerCase();
  const blocked = disabledStatuses.includes(status) || disabledStates.includes(state);
  const active = enabledStatuses.includes(status) && (state === '' || state === 'approved');
  const fullName = row['Full name']?.trim() || row['Full Name']?.trim();
  const firstName = row['First name']?.trim() || row['First Name']?.trim();
  const lastName = row['Last name']?.trim() || row['Last Name']?.trim();
  const name = fullName || [firstName, lastName].filter(Boolean).join(' ');
  const department = row.Department?.trim();
  return {
   sourceId: row['User Id']?.trim() || row['User ID'],
   email: row.Email,
   name,
   disabled: blocked ? true : active ? false : null,
   groups: department ? [`Department ${department}`] : [],
  };
 },
};
