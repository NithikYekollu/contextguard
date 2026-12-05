import { ALL_CATEGORIES } from './engine/scan.js';

export const DEFAULT_SETTINGS = {
  categories: ALL_CATEGORIES,
  disabledDetectors: [],
  autoLabel: true,
  label: 'contextguard-risk',
  alertComment: false,
  alertMinSeverity: 'high',
  jiraSweepJql: 'created >= -365d ORDER BY updated DESC',
  maxSweepItems: 2000
};
