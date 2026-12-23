"""Unit tests for JsonStorage class."""

import os
import json
import stat
import threading
import pytest
import json_database
from json_database import EncryptedJsonStorage, JsonDatabase, JsonStorage
from json_database.exceptions import DatabaseNotCommitted, EncryptedFileError, \
    SessionError


class TestJsonStorageErrorHandling:
    """Test error handling and exception paths in JsonStorage."""

    def test_load_nonexistent_file(self, temp_db_path):
        """Test loading from non-existent file."""
        fake_path = temp_db_path.replace("test.json", "nonexistent.json")
        storage = JsonStorage(fake_path, disable_lock=True)
        # Should not raise, just load empty
        assert len(storage) == 0

    def test_load_corrupted_json(self, tmp_path):
        """Test loading corrupted JSON file."""
        bad_file = tmp_path / "corrupt.json"
        bad_file.write_text("{bad json content")
        storage = JsonStorage(str(bad_file), disable_lock=True)
        # Should log error but not raise
        assert len(storage) == 0

    def test_reload_when_file_not_exists(self, tmp_path):
        """Test reload() raises DatabaseNotCommitted when file doesn't exist."""
        fake_path = str(tmp_path / "nonexistent.json")
        storage = JsonStorage(fake_path, disable_lock=True)
        storage["key"] = "value"
        # File was never created, so reload should fail
        with pytest.raises(DatabaseNotCommitted):
            storage.reload()

    def test_reload_survives_torn_write_then_recovers(self, tmp_path):
        """A reload() hitting a transient torn/corrupted write (e.g. an
        external editor caught mid-save) must not wipe out the last known
        good settings, and a later valid write must be picked up normally.
        """
        db_file = tmp_path / "settings.json"
        db_file.write_text(json.dumps({"volume": 5}))
        storage = JsonStorage(str(db_file), disable_lock=True)
        assert storage["volume"] == 5

        # Simulate a torn read: file caught mid-write, content is invalid.
        db_file.write_text('{"volume": 9, "unit"')
        storage.reload()
        # Previously loaded settings must survive a failed parse.
        assert storage["volume"] == 5

        # A later, valid write must be reflected normally.
        db_file.write_text(json.dumps({"volume": 9}))
        storage.reload()
        assert storage["volume"] == 9

    def test_store_without_path(self, tmp_path):
        """Test store with no path set."""
        storage = JsonStorage("", disable_lock=True)
        storage["key"] = "value"
        # Should not raise, just log warning
        storage.store()

    def test_context_manager_with_exception(self, tmp_path):
        """Test context manager propagates SessionError on store failure."""
        test_file = str(tmp_path / "test.json")
        storage = JsonStorage(test_file, disable_lock=True)
        storage["key"] = "value"
        storage.store()  # Create the file first
        # Now remove write permissions to cause store to fail
        try:
            with pytest.raises(SessionError):
                with storage:
                    storage["key"] = "modified"
                    os.chmod(test_file, 0o444)  # Read-only
        finally:
            os.chmod(test_file, 0o644)  # Restore permissions

    def test_merge_with_various_flags(self, temp_db_path):
        """Test merge with different parameter combinations."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["list"] = [1, 2]
        storage["key"] = "value"

        delta = {"list": [2, 3], "new": "item"}
        result = storage.merge(delta, merge_lists=True, skip_empty=False,
                              no_dupes=True, new_only=False)
        assert 1 in result["list"]
        assert 3 in result["list"]
        assert result["new"] == "item"

    def test_clear_method(self, temp_db_path):
        """Test clear method removes all items."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["a"] = 1
        storage["b"] = 2
        storage.clear()
        assert len(storage) == 0

    def test_remove_file_method(self, temp_db_path):
        """Test remove method deletes the file."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["key"] = "value"
        storage.store()
        assert os.path.exists(temp_db_path)
        storage.remove()
        assert not os.path.exists(temp_db_path)

    def test_remove_nonexistent_file(self, tmp_path):
        """Test remove on non-existent file doesn't raise."""
        storage = JsonStorage(str(tmp_path / "fake.json"), disable_lock=True)
        storage.remove()  # Should not raise


class TestJsonStorage:
    """Test suite for JsonStorage persistent dict."""

    def test_create_new_storage(self, temp_db_path):
        """Test creating a new JsonStorage with a non-existent file."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        assert isinstance(storage, dict)
        assert len(storage) == 0

    def test_store_and_load(self, temp_db_path, sample_dict_data):
        """Test storing data to file and loading it back."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update(sample_dict_data)
        storage.store()

        # Verify file exists
        assert os.path.exists(temp_db_path)

        # Load fresh instance
        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2 == sample_dict_data

    def test_persistence_across_sessions(self, temp_db_path):
        """Test that data persists across multiple JsonStorage instances."""
        # Session 1: Create and store
        storage1 = JsonStorage(temp_db_path, disable_lock=True)
        storage1["key1"] = "value1"
        storage1["key2"] = {"nested": "value"}
        storage1.store()

        # Session 2: Load and verify
        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["key1"] == "value1"
        assert storage2["key2"]["nested"] == "value"

    def test_dict_operations(self, temp_db_path):
        """Test standard dict operations on JsonStorage."""
        storage = JsonStorage(temp_db_path, disable_lock=True)

        # Test __setitem__ and __getitem__
        storage["key1"] = "value1"
        assert storage["key1"] == "value1"

        # Test update
        storage.update({"key2": "value2", "key3": "value3"})
        assert len(storage) == 3

        # Test __contains__
        assert "key1" in storage
        assert "nonexistent" not in storage

        # Test pop
        value = storage.pop("key1")
        assert value == "value1"
        assert "key1" not in storage

    def test_clear(self, temp_db_path):
        """Test clearing all data from storage."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"a": 1, "b": 2, "c": 3})
        assert len(storage) == 3

        storage.clear()
        assert len(storage) == 0
        assert dict(storage) == {}

    def test_reload_from_disk(self, temp_db_path, sample_dict_data):
        """Test reloading data from disk when file exists."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update(sample_dict_data)
        storage.store()

        # Modify in memory
        storage["extra_key"] = "should_disappear"

        # Reload from disk
        storage.reload()
        assert "extra_key" not in storage
        assert storage == sample_dict_data

    def test_reload_fails_when_file_not_committed(self, temp_db_path):
        """Test that reload raises DatabaseNotCommitted when file doesn't exist."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["key"] = "value"  # Add data but don't store

        with pytest.raises(DatabaseNotCommitted):
            storage.reload()

    def test_merge_simple(self, temp_db_path):
        """Test merging a simple dictionary."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"a": 1, "b": 2})

        new_data = {"c": 3, "d": 4}
        storage.merge(new_data)

        assert storage == {"a": 1, "b": 2, "c": 3, "d": 4}

    def test_merge_with_lists(self, temp_db_path):
        """Test merging with merge_lists=True."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"items": [1, 2, 3]})

        storage.merge({"items": [4, 5]}, merge_lists=True)
        # Should merge lists
        assert 4 in storage["items"]
        assert 5 in storage["items"]

    def test_merge_skip_empty(self, temp_db_path):
        """Test merging with skip_empty=True."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"a": 1, "b": "value"})

        storage.merge({"b": "", "c": 3}, skip_empty=True)
        # Empty value should be skipped
        assert storage["b"] == "value"
        assert storage["c"] == 3

    def test_merge_no_dupes(self, temp_db_path):
        """Test merging with no_dupes=True."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"items": [1, 2, 3]})

        storage.merge({"items": [2, 3, 4]}, merge_lists=True, no_dupes=True)
        # Should not duplicate 2 and 3
        assert storage["items"].count(2) == 1
        assert storage["items"].count(3) == 1

    def test_merge_new_only(self, temp_db_path):
        """Test merging with new_only=True."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"a": "original", "b": 2})

        storage.merge({"a": "new", "c": 3}, new_only=True)
        # Should not overwrite 'a', but add 'c'
        assert storage["a"] == "original"
        assert storage["c"] == 3

    def test_context_manager_commits(self, temp_db_path):
        """Test that context manager commits on exit."""
        with JsonStorage(temp_db_path, disable_lock=True) as storage:
            storage["key"] = "value"

        # Verify file was created and contains data
        assert os.path.exists(temp_db_path)
        with open(temp_db_path, 'r') as f:
            data = json.load(f)
        assert data["key"] == "value"

    def test_context_manager_exception_handling(self, temp_db_path):
        """Test that context manager raises SessionError on store failure."""
        # This is tricky to test without mocking. We'll test the happy path.
        with JsonStorage(temp_db_path, disable_lock=True) as storage:
            storage["key"] = "value"
        # Should not raise

    def test_remove_file(self, temp_db_path, sample_dict_data):
        """Test removing the storage file."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update(sample_dict_data)
        storage.store()

        assert os.path.exists(temp_db_path)
        storage.remove()
        assert not os.path.exists(temp_db_path)

    def test_utf8_encoding(self, temp_db_path):
        """Test that UTF-8 characters are properly stored and loaded."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["name"] = "François"
        storage["greeting"] = "こんにちは"
        storage["emoji"] = "🎉"
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["name"] == "François"
        assert storage2["greeting"] == "こんにちは"
        assert storage2["emoji"] == "🎉"

    def test_special_characters_in_values(self, temp_db_path):
        """Test storing special characters and escape sequences."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        special_data = {
            "newline": "line1\nline2",
            "tab": "col1\tcol2",
            "quote": 'He said "hello"',
            "backslash": "path\\to\\file"
        }
        storage.update(special_data)
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2 == special_data

    @pytest.mark.parametrize("char", ["\x85", "\u2028", "\u2029"])
    def test_line_separator_in_value_survives_reload(self, temp_db_path, char):
        """A Unicode line separator in a value does not break the file."""
        data = {"title": f"a{char}b", "comment": f"a{char}// b", "other": 1}
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update(data)
        storage.store()
        assert dict(JsonStorage(temp_db_path, disable_lock=True)) == data

    def test_numeric_types(self, temp_db_path):
        """Test storing various numeric types."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({
            "int": 42,
            "float": 3.14159,
            "negative": -100,
            "zero": 0,
            "large": 9999999999999999
        })
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["int"] == 42
        assert storage2["float"] == 3.14159
        assert storage2["negative"] == -100

    def test_boolean_values(self, temp_db_path):
        """Test storing boolean values."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update({"true_val": True, "false_val": False})
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["true_val"] is True
        assert storage2["false_val"] is False

    def test_none_value(self, temp_db_path):
        """Test storing None values."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["null_val"] = None
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["null_val"] is None

    def test_nested_structures(self, temp_db_path, nested_dict_data):
        """Test storing and retrieving deeply nested structures."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.update(nested_dict_data)
        storage.store()

        storage2 = JsonStorage(temp_db_path, disable_lock=True)
        assert storage2["level1"]["level2"]["level3"]["value"] == "deep"
        assert storage2["level1"]["level2"]["level3"]["count"] == 42

    def test_load_commented_json(self, temp_dir):
        """Test that JsonStorage can load JSON with line-based comments."""
        # Create a JSON file with line-based comments (the supported format)
        json_with_comments = """{
    // This is a comment on its own line
    "key1": "value1",
    // Another comment
    "key2": "value2"
}"""
        path = os.path.join(temp_dir, "commented.json")
        with open(path, 'w') as f:
            f.write(json_with_comments)

        storage = JsonStorage(path, disable_lock=True)
        # Should load without error (load_commented_json handles line comments)
        assert "key1" in storage
        assert storage["key1"] == "value1"

    def test_directory_creation(self, temp_dir):
        """Test that store() creates parent directories if they don't exist."""
        nested_path = os.path.join(temp_dir, "subdir1", "subdir2", "test.json")
        storage = JsonStorage(nested_path, disable_lock=True)
        storage["key"] = "value"
        storage.store()

        assert os.path.exists(nested_path)
        assert os.path.isfile(nested_path)

    def test_empty_storage_store(self, temp_db_path):
        """Test storing an empty JsonStorage."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.store()

        assert os.path.exists(temp_db_path)
        with open(temp_db_path, 'r') as f:
            data = json.load(f)
        assert data == {}


class TestJsonStorageAtomicWrite:
    """store() must never leave a half-written file on disk."""

    def test_crash_before_replace_keeps_original(self, temp_db_path,
                                                 monkeypatch):
        """A crash after the temp file is written keeps the old file intact."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["key"] = "original"
        storage.store()

        def boom(src, dst):
            raise OSError("simulated power cut")

        monkeypatch.setattr(os, "replace", boom)
        storage["key"] = "new value"
        with pytest.raises(OSError):
            storage.store()

        with open(temp_db_path, 'r') as f:
            data = json.load(f)
        assert data == {"key": "original"}

    def test_crash_before_replace_leaves_no_temp_file(self, temp_db_path,
                                                      monkeypatch):
        """The temp file is cleaned up when the replace fails."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["key"] = "original"
        storage.store()

        def boom(src, dst):
            raise OSError("simulated power cut")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError):
            storage.store()

        folder = os.path.dirname(temp_db_path)
        assert [f for f in os.listdir(folder) if f.startswith(".tmp_")] == []

    def test_store_writes_through_replace(self, temp_db_path, monkeypatch):
        """The destination is only ever touched by os.replace."""
        calls = []
        real_replace = os.replace

        def spy(src, dst):
            calls.append((src, dst))
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", spy)
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage["key"] = "value"
        storage.store()

        assert len(calls) == 1
        assert calls[0][1] == temp_db_path
        assert os.path.dirname(calls[0][0]) == os.path.dirname(temp_db_path)

    def test_store_keeps_file_permissions(self, temp_db_path):
        """Rewriting a file does not change its permissions."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        storage.store()
        os.chmod(temp_db_path, 0o600)

        storage["key"] = "value"
        storage.store()

        assert os.stat(temp_db_path).st_mode & 0o777 == 0o600

    def test_stored_file_is_always_parseable(self, temp_db_path):
        """Repeated stores of growing data always leave valid json."""
        storage = JsonStorage(temp_db_path, disable_lock=True)
        for i in range(20):
            storage[f"key{i}"] = "x" * (i * 100)
            storage.store()
            with open(temp_db_path, 'r') as f:
                assert json.load(f) == dict(storage)

    def test_symlinked_destination_stays_a_symlink(self, tmp_path):
        """A dotfile pointing at shared state must keep pointing at it.

        ``~/.config/hivemind/_identity.json -> /mnt/state/identity.json`` is
        a normal setup. Replacing the link with a regular file freezes the
        shared file and nothing says so.
        """
        target = tmp_path / "shared.json"
        target.write_text("{}")
        link = tmp_path / "link.json"
        link.symlink_to(target)

        storage = JsonStorage(str(link), disable_lock=True)
        storage["key"] = "value"
        storage.store()

        assert link.is_symlink()
        assert json.loads(target.read_text()) == {"key": "value"}

    @pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0,
                        reason="only root can give a file away")
    def test_root_store_keeps_the_owner_of_the_file(self, tmp_path):
        """`sudo hivemind-core add-client` must not hand the db to root.

        os.replace keeps the temp file's owner, so without a chown the
        unprivileged service that owns the file can no longer write it.
        """
        import pwd
        owner = pwd.getpwnam("nobody")
        db_file = tmp_path / "clients.json"
        db_file.write_text("{}")
        os.chown(db_file, owner.pw_uid, owner.pw_gid)

        storage = JsonStorage(str(db_file), disable_lock=True)
        storage["key"] = "value"
        storage.store()

        stat = os.stat(db_file)
        assert (stat.st_uid, stat.st_gid) == (owner.pw_uid, owner.pw_gid)


class TestStoreAfterFailedLoad:
    """store() keeps the text of a file that did not load."""

    BROKEN = '{"token": "abc",}'

    @staticmethod
    def texts(directory):
        return sorted(p.read_text() for p in directory.iterdir())

    def test_store_keeps_the_text(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage["new"] = 1
        storage.store()
        assert self.BROKEN in self.texts(tmp_path)

    def test_database_commit_keeps_the_text(self, tmp_path):
        path = tmp_path / "users.json"
        path.write_text(self.BROKEN)
        db = JsonDatabase("users", path=str(path), disable_lock=True)
        db.add_item({"name": "Alice"})
        db.commit()
        assert self.BROKEN in self.texts(tmp_path)

    def test_encrypted_store_keeps_the_text(self, tmp_path, encryption_key):
        path = tmp_path / "store.ejson"
        storage = EncryptedJsonStorage(encryption_key, str(path),
                                       disable_lock=True)
        storage["new"] = 1
        storage.store()
        path.write_text(self.BROKEN)
        with pytest.raises(EncryptedFileError):
            storage.reload()
        assert storage == {"new": 1}
        storage.store()
        assert self.BROKEN in self.texts(tmp_path)

    def test_store_keeps_the_text_without_hard_links(self, tmp_path,
                                                     monkeypatch):
        def no_links(src, dst):
            raise PermissionError("no hard links here")
        monkeypatch.setattr(os, "link", no_links)
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage["new"] = 1
        storage.store()
        assert self.BROKEN in self.texts(tmp_path)
        assert json.loads(path.read_text()) == {"new": 1}

    def test_kept_file_has_the_mode_of_the_original(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        path.chmod(0o600)
        storage = JsonStorage(str(path), disable_lock=True)
        storage.store()
        kept, = tmp_path.glob("store.json.*.corrupt")
        assert kept.stat().st_mode & 0o777 == 0o600

    def test_only_the_first_store_keeps_a_file(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage.store()
        storage.store()
        assert len(list(tmp_path.iterdir())) == 2

    def test_store_after_recovered_reload_adds_no_file(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        path.write_text('{"token": "abc"}')
        storage.reload()
        storage.store()
        assert list(tmp_path.iterdir()) == [path]

    def test_store_to_another_path_keeps_the_text(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage.store(str(tmp_path / "other.json"))
        assert path.read_text() == self.BROKEN
        storage.store()
        assert self.BROKEN in self.texts(tmp_path)

    def test_store_keeps_json_that_is_not_an_object(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text('{"token": "abc"}')
        storage = JsonStorage(str(path), disable_lock=True)
        path.write_text('["abc"]')
        with pytest.raises(TypeError):
            storage.reload()
        storage.store()
        assert '["abc"]' in self.texts(tmp_path)

    def test_store_after_failed_load_writes_the_new_data(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage["new"] = 1
        storage.store()
        assert dict(JsonStorage(str(path), disable_lock=True)) == {"new": 1}

    @pytest.mark.parametrize("hard_links", [True, False])
    def test_two_stores_in_one_clock_tick_keep_the_text(
            self, tmp_path, monkeypatch, hard_links):
        def no_links(src, dst):
            raise PermissionError("no hard links here")
        if not hard_links:
            monkeypatch.setattr(os, "link", no_links)
        monkeypatch.setattr(json_database, "time_ns", lambda: 42)
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        first = JsonStorage(str(path), disable_lock=True)
        second = JsonStorage(str(path), disable_lock=True)
        first["n"] = 1
        second["n"] = 2
        first.store()
        second.store()
        assert self.BROKEN in self.texts(tmp_path)
        assert json.loads(path.read_text()) == {"n": 2}

    @pytest.mark.parametrize("hard_links", [True, False])
    def test_store_saves_when_the_file_goes_before_it_is_kept(
            self, tmp_path, monkeypatch, hard_links):
        link = os.link
        path = tmp_path / "store.json"

        def link_after_remove(src, dst):
            path.unlink()
            if not hard_links:
                raise PermissionError("no hard links here")
            link(src, dst)
        monkeypatch.setattr(os, "link", link_after_remove)
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        storage["new"] = 1
        storage.store()
        assert json.loads(path.read_text()) == {"new": 1}
        assert list(tmp_path.iterdir()) == [path]

    def test_store_during_a_good_reload_adds_no_file(self, tmp_path,
                                                     monkeypatch):
        path = tmp_path / "store.json"
        path.write_text('{"token": "abc"}')
        storage = JsonStorage(str(path), disable_lock=True)
        load = json_database.load_commented_json
        parsing, stored = threading.Event(), threading.Event()

        def load_around_a_store(filename):
            parsing.set()
            assert stored.wait(10)
            return load(filename)
        monkeypatch.setattr(json_database, "load_commented_json",
                            load_around_a_store)
        reload = threading.Thread(target=storage.reload)
        reload.start()
        assert parsing.wait(10)
        storage.store()
        stored.set()
        reload.join(10)
        assert list(tmp_path.iterdir()) == [path]

    def test_failed_directory_flush_does_not_keep_good_files(
            self, tmp_path, monkeypatch):
        fsync = os.fsync

        def no_directory_fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("no directory fsync here")
            fsync(fd)
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage(str(path), disable_lock=True)
        monkeypatch.setattr(os, "fsync", no_directory_fsync)
        for n in range(3):
            storage["n"] = n
            with pytest.raises(OSError, match="no directory fsync"):
                storage.store()
        kept, = tmp_path.glob("*.corrupt")
        assert kept.read_text() == self.BROKEN
        assert json.loads(path.read_text()) == {"n": 2}

    @pytest.mark.parametrize("text", ["[1, 0]", "[]", '""'])
    def test_store_keeps_a_non_object_that_loads_without_error(self, tmp_path,
                                                               text):
        path = tmp_path / "store.json"
        path.write_text(text)
        storage = JsonStorage(str(path), disable_lock=True)
        storage.store()
        assert text in [p.read_text() for p in tmp_path.glob("*.corrupt")]

    def test_store_through_another_spelling_keeps_the_text(self, tmp_path,
                                                           monkeypatch):
        monkeypatch.chdir(tmp_path)
        path = tmp_path / "store.json"
        path.write_text(self.BROKEN)
        storage = JsonStorage("store.json", disable_lock=True)
        storage.store(str(path))
        kept, = tmp_path.glob("*.corrupt")
        assert kept.read_text() == self.BROKEN

    def test_store_after_good_load_adds_no_file(self, tmp_path):
        path = tmp_path / "store.json"
        path.write_text('{"token": "abc"}')
        storage = JsonStorage(str(path), disable_lock=True)
        storage["new"] = 1
        storage.store()
        assert list(tmp_path.iterdir()) == [path]


class TestStoreDirectoryRace:
    """Another process may create the directory after the isdir check."""

    def test_store_when_directory_appears_after_check(self, tmp_path, monkeypatch):
        target = tmp_path / "apps" / "settings.json"
        target.parent.mkdir()
        monkeypatch.setattr("json_database.isdir", lambda _: False)
        storage = JsonStorage(str(target), disable_lock=True)
        storage["key"] = "value"
        storage.store()
        with open(target) as f:
            assert json.load(f) == {"key": "value"}
