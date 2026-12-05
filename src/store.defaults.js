import { ALL_CATEGORIES } from './engine/scan.js';

export const DEFAULT_SETTINGS = {
  categories: ALL_CATEGORIES,
  disabledDetectors: [],
  autoLabel: true,
  label: 'contextguard-risk',
  alertComment: false,
  alertMinSeverity: 'high',
  jiraSweepJql: 'created >= -365d ORDER BY updated DESC',
  maxSweepItems: 2000,
  // Regulated-data auto-redaction for service desks (PCI/HIPAA scope reduction). Off by default.
  autoRedact: false,
  autoRedactDetectors: ['payment-card', 'us-ssn', 'medicare-mbi', 'medical-record-number', 'phi-table', 'ssn-table', 'iban', 'us-bank-routing'],
  autoRedactNotify: true
};
