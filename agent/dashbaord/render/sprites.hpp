// The nodes as 16 x 16 pixel art. '.': nothing; k 1 2 3 w: from the node's own color, dark to light; other letters: colors
// of their own, see kInks. A sprite is known by the color of its kind (View::color_of), so the engine needs no change.
#pragma once
#include <string_view>

inline constexpr std::string_view kInks = ".k123wylbgvu"; // y: light in a window, l: wall, paper, b: wood, g: gold, v u: cloth
inline constexpr int kSprites = 9, kWizard = 7;
inline constexpr std::string_view kArt[kSprites] = {
    // domain: a castle
    ".......kyy......" ".......kyyy....." ".......kyy......" "kkk.kkkkkkkk.kkk" "kwkkkw33332kkk2k" "kw3333333322222k" "k33333333322222k" "k3kyk33333kyk22k"
    "k3kyk33333kyk22k" "k33333333322222k" "k22233kkkk32221k" "k2333kbbbbk3221k" "k3333kbbbbk3222k" "k3233kbbbgk3212k" "k2222kbbbbk2111k" "kkkkkkkkkkkkkkkk",
    // subdomain: a house
    "................" ".......kk......." "......k3wk.bb..." ".....k3333kbb..." "....k333333kb..." "...k33w33222k..." "..k3333332222k.." ".k333333222221k."
    "kkkkkkkkkkkkkkkk" "..kllllllllllk.." "..klkkklkkkklk.." "..klkyklkbbklk.." "..klkkklkbbklk.." "..klllllkbgklk.." "..kkkkkkkkkkkk.." "................",
    // address: a signpost
    "................" ".......kk......." "..kkkkkkkkkkk..." "..k3w33333332k.." "..k3kk3kk3kk32k." "..k3333333333k.." "..kkkkkkkkkkk..." "......kbbk......"
    "...kkkkkkkkkkk.." "..k33333333322k." ".k23kk3kk3kk32k." "..k22222222222k." "...kkkkkkkkkkkk." "......kbbk......" "......kbbk......" ".....kkkkkk.....",
    // port, service: a portal
    "................" "....kkkkkkkk...." "...k3w333322k..." "..k3kkkkkkkk2k.." "..k3k111111k2k.." ".k3k13www321k2k." ".k3kw31112w1k2k." ".k3k31w3321wk2k."
    ".k3k13w1w132k2k." ".k3k123w1332k2k." ".k3k1123ww31k2k." ".k3kw1122231k2k." ".k3k13111123k2k." ".k2k11333311k1k." "kk2kkkkkkkkkk2kk" "kkkkkkkkkkkkkkkk",
    // url, endpoint: a scroll
    "................" "..kkkkkkkkkkk..." ".k3w333333322k.." ".k2k3333333k2k.." "..kkllllllllk..." "...klkkkkkklk..." "...kllllllllk..." "...klkkkkkllk..."
    "...kllllllllk..." "...klkkkkkklk..." "...kllllllllk..." "...klkkkklllk..." "..kkkkkkkkkkkk.." ".k3w3333333322k." ".k222222222211k." "..kkkkkkkkkkkk..",
    // technology: a gear
    "......kkkk......" "..kk.kk33kk.kk.." ".k33kk3333kk22k." ".k3w3333333222k." "..k3333333322k.." ".kk333kkkk222kk." "kk333k....k222kk" "k3333k....k2222k"
    "k3333k....k2222k" "kk333k....k222kk" ".kk333kkkk222kk." "..k3333332222k.." ".k333333222221k." ".k33kk3322kk21k." "..kk.kk22kk.kk.." "......kkkk......",
    // finding: a skull
    "....kkkkkkkk...." "..kk3www3333kk.." ".k3wwww3333322k." ".k3www33333322k." "k3ww33333333222k" "k33333333333222k" "k33kkkk33kkkk22k" "k33kykk33kykk22k"
    "k33kkkk33kkkk22k" ".k33333kk33222k." ".kk3333333322kk." "..kk33k33k22kk.." "...k33k33k22k..." "...k33k33k22k..." "...kkkkkkkkkk..." "................",
    // the agent: a wizard
    "........kkk....." "......kk33k....." ".....k3w33k....." "....k3w332k....." "...k3333322k...." ".kkkkkkkkkkkkk.." ".k33333333222k.." "..kkkkkkkkkkk..."
    "...kkykkykkk...." "...kkykkykkk...." "...kkkkkkkkk...." "..kvvvvvvvvvk..." ".kvvvuvvvuvvvk.." ".kkvvuvvvuvvkk.." "..kvvuvvvuvvk..." "..kkkkkkkkkkk...",
    // not responding: a gravestone
    "................" ".....kkkkkk....." "...kk3w3332kk..." "..k3w33333322k.." "..k3333kk3322k.." "..k3333kk3322k.." "..k33kkkkkk22k.." "..k33kkkkkk22k.."
    "..k3333kk3322k.." "..k3333kk3322k.." "..k3333kk3322k.." "..k3333333322k.." "..k3233333222k.." ".kkkkkkkkkkkkkk." "k11211211211211k" "kkkkkkkkkkkkkkkk"};
static_assert([] { // a slip in the drawing does not compile
    for (auto a : kArt) { if (a.size() != 256) return false; for (char c : a) if (kInks.find(c) == kInks.npos) return false; }
    return true;
}());
