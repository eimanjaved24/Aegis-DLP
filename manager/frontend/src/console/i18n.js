// Translations for the console chrome (navigation, drawer, page titles).
// Anything without an entry falls back to English, so adding a page never
// breaks the other languages. Order in each array: [German, French].
const LD = {
  'Dashboard': ['Übersicht', 'Tableau de bord'],
  'Charts': ['Diagramme', 'Graphiques'],
  'Incidents': ['Vorfälle', 'Incidents'],
  'OVERVIEW': ['ÜBERSICHT', 'APERÇU'],
  'PROTECTION': ['SCHUTZ', 'PROTECTION'],
  'ADMIN': ['VERWALTUNG', 'ADMIN'],
  'Endpoints': ['Endgeräte', 'Terminaux'],
  'Policies': ['Richtlinien', 'Politiques'],
  'File Activity': ['Dateiaktivität', 'Activité fichiers'],
  'Browser Activity': ['Browseraktivität', 'Activité navigateur'],
  'Print Activity': ['Druckaktivität', 'Activité impression'],
  'USB Devices': ['USB-Geräte', 'Appareils USB'],
  'Bluetooth Devices': ['Bluetooth-Geräte', 'Appareils Bluetooth'],
  'Network Monitoring': ['Netzwerküberwachung', 'Surveillance réseau'],
  'Reports': ['Berichte', 'Rapports'],
  'Update Notification': ['Update-Benachrichtigung', 'Notification de mise à jour'],
  'Login History': ['Anmeldeverlauf', 'Historique de connexion'],
  'Audit Log': ['Prüfprotokoll', 'Journal d’audit'],
  'Users': ['Benutzer', 'Utilisateurs'],
  'Security': ['Sicherheit', 'Sécurité'],
  'MORE': ['WEITERE', 'AUTRES'],
  'Sign out': ['Abmelden', 'Se déconnecter'],
  'Replay': ['Wiederholen', 'Rejouer'],
  'Search or jump to…': ['Suchen oder springen…', 'Rechercher ou aller à…'],
  'Live overview of endpoints, incidents and alerts.': ['Live-Überblick über Endgeräte, Vorfälle und Warnungen.', 'Vue en direct des terminaux, incidents et alertes.'],
  'Explore incident patterns across channels and time.': ['Vorfallmuster nach Kanal und Zeit erkunden.', 'Explorez les incidents par canal et par moment.'],
  'Customize': ['Anpassen', 'Personnaliser'],
  'Changes apply instantly and are remembered.': ['Änderungen gelten sofort und werden gespeichert.', 'Les changements s’appliquent tout de suite et sont conservés.'],
  'Mode': ['Modus', 'Mode'],
  'Light': ['Hell', 'Clair'],
  'Dark': ['Dunkel', 'Sombre'],
  'Light mode': ['Heller Modus', 'Mode clair'],
  'Dark mode': ['Dunkler Modus', 'Mode sombre'],
  'Color theme': ['Farbthema', 'Thème de couleur'],
  'Density': ['Dichte', 'Densité'],
  'Compact': ['Kompakt', 'Compact'],
  'Comfortable': ['Komfortabel', 'Confortable'],
  'Spacious': ['Geräumig', 'Spacieux'],
  'Layout': ['Layout', 'Disposition'],
  'Sidebar': ['Seitenleiste', 'Barre latérale'],
  'Top nav': ['Obere Leiste', 'Barre du haut'],
  'Container': ['Container', 'Conteneur'],
  'Fluid': ['Fließend', 'Fluide'],
  'Boxed': ['Begrenzt', 'Encadré'],
  'Direction': ['Richtung', 'Direction'],
  'Language': ['Sprache', 'Langue'],
  'Reset to default': ['Zurücksetzen', 'Réinitialiser'],
};

export function makeT(lang) {
  return (key) => {
    const row = LD[key];
    if (lang === 'en' || !row) return key;
    return row[lang === 'de' ? 0 : 1] || key;
  };
}
