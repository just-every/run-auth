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
  const fullName = row['Full name'] ?? row['Full Name'];
  const firstName = row['First name'] ?? row['First Name'];
  const lastName = row['Last name'] ?? row['Last Name'];
  const name = fullName?.trim() || [firstName?.trim(), lastName?.trim()].filter(Boolean).join(' ');
  const department = row.Department?.trim();
  return {
   sourceId: row['User Id'] ?? row['User ID'],
   email: row.Email,
   name,
   disabled: blocked ? true : enabledStatuses.includes(status) ? false : null,
   groups: department ? [`Department ${department}`] : [],
  };
 },
};
