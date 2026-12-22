import { textLabel } from './ui';

export const providers = {
  ollama: textLabel('Ollama · local'),
  openai: 'OpenAI',
  anthropic: 'Anthropic Claude',
  gemini: 'Google Gemini',
  venice: 'Venice AI',
};
export const tasks = {
  phishing: textLabel('Check for phishing'),
  summary: textLabel('Summarize'),
  translation: textLabel('Translate'),
  reply: textLabel('Draft a reply'),
};
export type Provider = keyof typeof providers;
export type Task = keyof typeof tasks;
export type Routes = Partial<Record<Task, { provider: Provider; model: string }>>;
export const taskList = Object.keys(tasks) as Task[];
