// OneLogin Activity > Reports > User Details uses these column labels.
const columns = ['User Id', 'Email', 'Full name', 'First name', 'Last name', 'Status', 'State', 'Department'];
const required = ['User Id', 'Email', 'Status', 'State'];
const disabledStatuses = ['suspended', 'inactive', 'suspended/inactive', 'unactivated', 'locked'];
const disabledStates = ['unapproved', 'rejected', 'unlicensed'];
const enabledStatuses = ['active', 'never invited', 'never logged in'];

export const oneLoginCsv = {
 system: 'onelogin',
 format: 'csv',
 label: 'OneLogin User Details report (CSV)',
 detect: headers => required.every(column => headers.includes(column)),
 columns,
 map(row) {
  const status = row.Status.trim().toLowerCase();
  const state = row.State.trim().toLowerCase();
  const blocked = disabledStatuses.includes(status) || disabledStates.includes(state);
  const name = row['Full name']?.trim() || [row['First name']?.trim(), row['Last name']?.trim()].filter(Boolean).join(' ');
  const department = row.Department?.trim();
  return {
   sourceId: row['User Id'],
   email: row.Email,
   name,
   disabled: blocked ? true : enabledStatuses.includes(status) ? false : null,
   groups: department ? [`Department ${department}`] : [],
  };
 },
};
