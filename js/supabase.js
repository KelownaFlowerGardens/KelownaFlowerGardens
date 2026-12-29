
import { createClient } from
  'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm';

// ======================================
// KELOWNA FLOWER GARDENS
// SUPABASE CONNECTION
// ======================================

const SUPABASE_URL = 'https://omblnrxzooszusuwrysa.supabase.co/rest/v1/';

const SUPABASE_PUBLISHABLE_KEY = 
  'sb_publishable_JJyYUcn9Kf7lytp3QaL10g_2bRlgkqf';

// Create Supabase connection

export const supabase = createClient(
  SUPABASE_URL,
  SUPABASE_PUBLISHABLE_KEY
);
