// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RAKE operation.
 * -----------------------------------------------------------------------------
 */

use std::collections::{HashMap, HashSet};

use regex::Regex;

use super::{Failure, Param};

/// RAKE (Rapid Keyword Extraction) operation
struct RakeTransform;

impl RakeTransform {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input).to_lowercase();
        let input_str = input_str.trim();

        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let word_delim_regex = args.first().and_then(|a| a.as_str()).unwrap_or(r"\s");
        let sent_delim_regex = args.get(1).and_then(|a| a.as_str()).unwrap_or(r"\.\s|\n");
        let stop_words_str = args.get(2).and_then(|a| a.as_str()).unwrap_or("");

        let word_regex = Regex::new(word_delim_regex)
            .map_err(|e| Failure::InvalidInput(format!("Invalid word regex: {}", e)))?;
        let sent_regex = Regex::new(sent_delim_regex)
            .map_err(|e| Failure::InvalidInput(format!("Invalid sentence regex: {}", e)))?;

        let mut stop_words: HashSet<String> = stop_words_str
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .collect();
        stop_words.insert("".to_string());

        let sentences: Vec<&str> = sent_regex.split(input_str).collect();
        let mut tokens_list: Vec<String> = Vec::new();
        let mut word_frequencies: HashMap<String, usize> = HashMap::new();
        let mut phrases: Vec<Vec<String>> = Vec::new();

        for sent in sentences {
            let split_sent: Vec<&str> = word_regex.split(sent).collect();
            let mut start_index = 0;

            for i in 0..split_sent.len() {
                let token = split_sent[i];
                if stop_words.contains(token) {
                    let phrase: Vec<String> = split_sent[start_index..i]
                        .iter()
                        .filter(|&&s| !s.is_empty())
                        .map(|&s| s.to_string())
                        .collect();
                    if !phrase.is_empty() {
                        phrases.push(phrase);
                    }
                    start_index = i + 1;
                } else {
                    let token_string = token.to_string();
                    if !token_string.is_empty() {
                        *word_frequencies.entry(token_string.clone()).or_insert(0) += 1;
                        if !tokens_list.contains(&token_string) {
                            tokens_list.push(token_string);
                        }
                    }
                }
            }
            let phrase: Vec<String> = split_sent[start_index..]
                .iter()
                .filter(|&&s| !s.is_empty())
                .map(|&s| s.to_string())
                .collect();
            if !phrase.is_empty() {
                phrases.push(phrase);
            }
        }

        // Deduplicate phrases
        let mut unique_phrases = Vec::new();
        let mut seen_phrases = HashSet::new();
        for phrase in phrases {
            if seen_phrases.insert(phrase.clone()) {
                unique_phrases.push(phrase);
            }
        }
        let phrases = unique_phrases;

        if tokens_list.is_empty() {
            return Ok(Vec::new());
        }

        let num_tokens = tokens_list.len();
        let mut degrees = vec![0usize; num_tokens];
        let token_to_index: HashMap<String, usize> = tokens_list
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i))
            .collect();

        // Sum column totals directly. A token occurs once per partner in the phrase.
        for phrase in &phrases {
            let partners = phrase
                .iter()
                .filter(|w| token_to_index.contains_key(*w))
                .count();
            for word in phrase {
                if let Some(&i) = token_to_index.get(word) {
                    degrees[i] += partners;
                }
            }
        }
        let degree_scores: Vec<_> = tokens_list
            .iter()
            .zip(degrees)
            .map(|(w, d)| d as f64 / *word_frequencies.get(w).unwrap_or(&1) as f64)
            .collect();
        let mut phrase_scores: Vec<(f64, String)> = phrases
            .iter()
            .map(|phrase| {
                let mut score = 0.0;
                for token in phrase {
                    if let Some(&idx) = token_to_index.get(token) {
                        score += degree_scores[idx];
                    }
                }
                (score, phrase.join(" "))
            })
            .collect();

        phrase_scores.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        let mut output = String::from("Scores: , Keywords: \n");
        for (score, phrase) in phrase_scores {
            output.push_str(&format!("{}, {}\n", score, phrase));
        }

        Ok(output.trim_end().as_bytes().to_vec())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    word_delimiter_regex: String,
    sentence_delimiter_regex: String,
    stop_words: String,
}
impl Default for Params {
    fn default() -> Self {
        Self{word_delimiter_regex:"\\s".into(),sentence_delimiter_regex:"\\.\\s|\\n".into(),stop_words:"i,me,my,myself,we,our,ours,ourselves,you,you're,you've,you'll,you'd,your,yours,yourself,yourselves,he,him,his,himself,she,she's,her,hers,herself,it,it's,its,itsef,they,them,their,theirs,themselves,what,which,who,whom,this,that,that'll,these,those,am,is,are,was,were,be,been,being,have,has,had,having,do,does',did,doing,a,an,the,and,but,if,or,because,as,until,while,of,at,by,for,with,about,against,between,into,through,during,before,after,above,below,to,from,up,down,in,out,on,off,over,under,again,further,then,once,here,there,when,where,why,how,all,any,both,each,few,more,most,other,some,such,no,nor,not,only,own,same,so,than,too,very,s,t,can,will,just,don,don't,should,should've,now,d,ll,m,o,re,ve,y,ain,aren,aren't,couldn,couldn't,didn,didn't,doesn,doesn't,hadn,hadn't,hasn,hasn't,haven,haven't,isn,isn't,ma,mightn,mightn't,mustn,mustn't,needn,needn't,shan,shan't,shouldn,shouldn't,wasn,wasn't,weren,weren't,won,won't,wouldn,wouldn't".into()}
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rake", self, data, max, |input, args| {
            RakeTransform.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rake",3290,super::Text,super::Text).with_metadata(info!("analysis","Rapid Keyword Extraction (RAKE) RAKE is a domain-independent keyword extraction algorithm in Natural Language Processing. The list of stop words are from the NLTK python package",["分析"],"An orange fruit. Blue clouds.","text"))}
