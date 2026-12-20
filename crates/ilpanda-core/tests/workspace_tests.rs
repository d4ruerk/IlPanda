use ilpanda_core::workspace::WorkspaceStore;

#[test]
fn test_persistent_and_temporary_profiles_workspaces_folders_bookmarks() {
    let tmp_dir = std::env::temp_dir().join(format!("ilpanda_ws_test_{}", std::process::id()));
    let store_path = tmp_dir.join("workspace.json");
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Fresh installation must have ZERO pre-configured users, workspaces, bookmarks, or sites
    let mut store = WorkspaceStore::default_store();
    assert!(store.profiles.is_empty());
    assert!(store.active_profile().is_none());

    // Create a persistent profile — starts completely clean as well
    let work_prof_id = store.create_profile("Ufficio", false);
    {
        let active = store.active_profile().expect("active profile");
        assert_eq!(active.name, "Ufficio");
        assert!(!active.is_temporary);
        assert!(active.workspaces.is_empty());
        assert!(active.folders.is_empty());
        assert!(active.visited_sites.is_empty());
        assert!(active.pinned_shortcuts.is_empty());
    }

    let ws_id = store.create_workspace("Progetti Rust");
    let fld_id = store.create_folder("Docs");
    let bm_id = store.add_bookmark(Some(&fld_id), "Rust Lang", "https://www.rust-lang.org");
    let sc_id = store.add_shortcut("GitHub", "github.com");
    store.record_shield_savings(14, 1024 * 512, 8);

    {
        let active = store.active_profile().unwrap();
        assert_eq!(active.id, work_prof_id);
        assert_eq!(active.active_workspace_id, ws_id);
        assert!(active
            .folders
            .iter()
            .any(|f| f.id == fld_id && f.bookmarks.iter().any(|b| b.id == bm_id)));
        assert_eq!(active.pinned_shortcuts.len(), 1);
        assert_eq!(active.pinned_shortcuts[0].url, "https://github.com");
        assert_eq!(active.stats.ads_trackers_blocked, 14);
        assert_eq!(active.stats.bandwidth_saved_bytes, 1024 * 512);
    }

    // Record real site visits
    store.record_site_visit("https://www.youtube.com/watch?v=123");
    store.record_site_visit("https://www.youtube.com/feed");
    store.record_site_visit("https://ko-fi.com/d4ruerk");
    {
        let active = store.active_profile().unwrap();
        assert_eq!(active.visited_sites[0].origin, "https://ko-fi.com");
        assert_eq!(active.visited_sites[1].origin, "https://www.youtube.com");
        assert_eq!(active.visited_sites[1].visit_count, 2);
    }

    // Create a temporary RAM-only profile
    let temp_id = store.create_profile("Ospite", true);
    assert_eq!(store.active_profile().unwrap().id, temp_id);
    assert!(store.active_profile().unwrap().is_temporary);
    store.add_bookmark(None, "Efimero", "https://example.com");
    store.record_site_visit("https://secret.example.com/");

    // Save to disk: temporary profiles must be stripped, active_profile_id falls back to persistent
    store.save_to_file(&store_path).expect("save workspace");

    let reloaded = WorkspaceStore::load_from_file(&store_path);
    assert_eq!(reloaded.profiles.len(), 1);
    assert!(reloaded.profiles.iter().all(|p| !p.is_temporary));
    assert!(!reloaded.profiles.iter().any(|p| p.id == temp_id));
    let reloaded_work = reloaded
        .profiles
        .iter()
        .find(|p| p.id == work_prof_id)
        .unwrap();
    assert_eq!(reloaded_work.visited_sites.len(), 2);
    assert_eq!(reloaded_work.pinned_shortcuts[0].id, sc_id);

    // Delete works for any profile including the last one
    let mut store_del = reloaded;
    // Multiple distinct shortcuts must append cleanly without replacing slot 0
    assert!(store_del.switch_profile(&work_prof_id));
    let sc2 = store_del.add_shortcut("Mozilla", "https://www.mozilla.org");
    let sc3 = store_del.add_shortcut("Arch", "https://archlinux.org");
    let bm_id = store_del.add_bookmark(None, "Old Name", "https://old.example.com");
    let fid = store_del.active_profile().unwrap().folders[0].id.clone();
    assert!(store_del.update_bookmark(&fid, &bm_id, "New Name", "https://new.example.com"));
    assert_eq!(
        store_del.active_profile().unwrap().folders[0]
            .bookmarks
            .iter()
            .find(|b| b.id == bm_id)
            .map(|b| (b.title.as_str(), b.url.as_str())),
        Some(("New Name", "https://new.example.com"))
    );
    {
        let active = store_del.active_profile().unwrap();
        assert_eq!(active.pinned_shortcuts.len(), 3);
        assert_eq!(active.pinned_shortcuts[0].id, sc_id);
        assert_eq!(active.pinned_shortcuts[1].id, sc2);
        assert_eq!(active.pinned_shortcuts[2].id, sc3);
    }

    assert!(store_del.delete_profile(&work_prof_id));
    assert!(store_del.profiles.is_empty());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
