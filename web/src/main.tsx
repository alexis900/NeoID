import { createRoot } from 'react-dom/client';
import { App } from './App.js';
import { httpClient } from './api/http.js';
import { mockClient } from './api/mock.js';
import '../vendor/neoui/packages/tokens/src/tokens.css';
import '../vendor/neoui/packages/react/src/styles.css';
import './styles.css';

const container = document.getElementById('root');
if (!container) throw new Error('Missing #root');
const client = import.meta.env.VITE_API_MODE === 'http' ? httpClient : mockClient;
createRoot(container).render(<App client={client} />);
