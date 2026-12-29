
import { createClient } from
  'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm';

// ======================================
// KELOWNA FLOWER GARDENS
// SUPABASE CONNECTION
// ======================================

const SUPABASE_URL = 'PASTE_YOUR_PROJECT_URL_HERE';

const SUPABASE_PUBLISHABLE_KEY =
  'PASTE_YOUR_PUBLISHABLE_KEY_HERE';

// Create Supabase connection

export const supabase = createClient(
  SUPABASE_URL,
  SUPABASE_PUBLISHABLE_KEY
);
