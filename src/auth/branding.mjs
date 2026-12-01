import installationBranding from '../branding.json' with { type: 'json' };

export const defaultBranding = {
 name: 'Auth',
 primaryColor: '#14536E',
 tagline: 'Identity for your business',
 signInDescription: '',
};

export const brandingFor = organizationId => !organizationId || organizationId === 'root' ? installationBranding : defaultBranding;
export const brandingStylesheetPath = '/brand/palette.css';
export const brandingStylesheet = brand => brand === installationBranding
 ? `<link rel="stylesheet" href="${brandingStylesheetPath}">` : '';
