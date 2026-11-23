//! Execute client-initiated command tasks. Each QUIC bi-stream carries one request and
//! one result; execution runs off the async reactor and output/timeout are bounded.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use yunhuan_core::quic::commandstream::{self, CommandRequest, CommandResponse};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;

pub fn handle_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> pf_clipboard::CommandHandlerFuture {
    Box::pin(async move {
        let task = match commandstream::read_request(&mut recv).await {
            Ok(task) => task,
            Err(e) => {
                tracing::warn!(error = %e, "command request rejected");
                return;
            }
        };
        tracing::info!(task_id = %task.id, shell = %task.shell, "command task started");
        let result = match tokio::task::spawn_blocking(move || execute(&task)).await {
            Ok(result) => result,
            Err(e) => {
                tracing::warn!(error = %e, "command worker join failed");
                return;
            }
        };
        tracing::info!(
            task_id = %result.id,
            status = %result.status,
            exit_code = ?result.exit_code,
            duration_ms = result.duration_ms,
            "command task finished"
        );
        if let Err(e) = commandstream::write_response(&mut send, &result).await {
            tracing::warn!(task_id = %result.id, error = %e, "command result write failed");
        }
    })
}

fn execute(task: &CommandRequest) -> CommandResponse {
    let started = Instant::now();
    if task.id.trim().is_empty() || task.command.trim().is_empty() {
        let mut result = result_for(task, started);
        result.status = "rejected".to_string();
        result.stderr = "command id and text must not be empty".to_string();
        return result.finish(started);
    }
    match task.shell.trim().to_ascii_lowercase().as_str() {
        "cmd" => execute_capture(task, started, "cmd"),
        "powershell" => execute_capture(task, started, "powershell"),
        "interactive" => execute_interactive(task, started),
        other => {
            let mut result = result_for(task, started);
            result.status = "rejected".to_string();
            result.stderr = format!("unsupported shell: {other}");
            result.finish(started)
        }
    }
}

fn result_for(task: &CommandRequest, started: Instant) -> CommandResponse {
    CommandResponse {
        id: task.id.clone(),
        status: "failed".to_string(),
        exit_code: None,
        pid: None,
        stdout: String::new(),
        stderr: String::new(),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

trait Finish {
    fn finish(self, started: Instant) -> CommandResponse;
}

impl Finish for CommandResponse {
    fn finish(mut self, started: Instant) -> CommandResponse {
        self.duration_ms = started.elapsed().as_millis() as u64;
        self
    }
}

#[cfg(windows)]
fn execute_interactive(task: &CommandRequest, started: Instant) -> CommandResponse {
    let mut result = result_for(task, started);
    match crate::interactive::spawn_in_active_session(&format!("cmd.exe /c {}", task.command), None)
    {
        Ok(pid) => {
            result.status = "started".to_string();
            result.pid = Some(pid);
        }
        Err(e) => {
            result.stderr = format!("interactive launch failed: {e:#}");
        }
    }
    result.finish(started)
}

#[cfg(not(windows))]
fn execute_interactive(task: &CommandRequest, started: Instant) -> CommandResponse {
    let mut result = result_for(task, started);
    result.status = "rejected".to_string();
    result.stderr = "interactive launch is only supported on Windows".to_string();
    result.finish(started)
}

fn execute_capture(task: &CommandRequest, started: Instant, shell: &str) -> CommandResponse {
    let mut result = result_for(task, started);
    let timeout = Duration::from_secs(task.timeout_sec.clamp(1, 300));
    let mut command = shell_command(shell, &task.command);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            result.stderr = format!("process spawn failed: {e}");
            return result.finish(started);
        }
    };
    result.pid = Some(child.id());
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out = read_capped(stdout);
    let err = read_capped(stderr);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => {
                timed_out = true;
                kill_process_tree(&mut child);
                break None;
            }
            Err(e) => {
                result.stderr = format!("process wait failed: {e}");
                kill_process_tree(&mut child);
                break None;
            }
        }
    };
    let _ = child.wait();
    result.stdout =
        String::from_utf8_lossy(&out.recv_timeout(Duration::from_secs(2)).unwrap_or_default())
            .into_owned();
    let stderr_text =
        String::from_utf8_lossy(&err.recv_timeout(Duration::from_secs(2)).unwrap_or_default())
            .into_owned();
    if !stderr_text.is_empty() {
        result.stderr = stderr_text;
    }
    match status {
        Some(status) if status.success() => {
            result.status = "succeeded".to_string();
            result.exit_code = status.code();
        }
        Some(status) => {
            result.exit_code = status.code();
        }
        None if timed_out => {
            result.status = "timeout".to_string();
            if result.stderr.is_empty() {
                result.stderr =
                    format!("command exceeded {}s and was terminated", timeout.as_secs());
            }
        }
        None => {}
    }
    result.finish(started)
}

fn shell_command(shell: &str, command: &str) -> Command {
    #[cfg(windows)]
    match shell {
        "powershell" => {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &format!(
                    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); $OutputEncoding = [System.Text.UTF8Encoding]::new(); {command}"
                ),
            ]);
            c
        }
        _ => {
            let mut c = Command::new("cmd.exe");
            c.args(["/d", "/s", "/c", &format!("chcp 65001>nul && {command}")]);
            c
        }
    }
    #[cfg(not(windows))]
    {
        let _ = shell;
        let mut c = Command::new("/bin/sh");
        c.args(["-c", command]);
        c
    }
}

fn read_capped<R: Read + Send + 'static>(mut pipe: R) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let keep = MAX_OUTPUT_BYTES.saturating_sub(out.len()).min(n);
                    out.extend_from_slice(&buf[..keep]);
                }
            }
        }
        let _ = sender.send(out);
    });
    receiver
}

#[cfg(windows)]
fn kill_process_tree(child: &mut Child) {
    let _ = Command::new("taskkill")
        .args(["/pid", &child.id().to_string(), "/t", "/f"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

#[cfg(not(windows))]
fn kill_process_tree(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(command: &str) -> CommandRequest {
        CommandRequest {
            id: "test-1".to_string(),
            command: command.to_string(),
            shell: "cmd".to_string(),
            timeout_sec: 5,
        }
    }

    #[test]
    fn output_is_capped() {
        let output = read_capped(std::io::Cursor::new(vec![7u8; MAX_OUTPUT_BYTES + 100]));
        assert_eq!(output.recv().unwrap().len(), MAX_OUTPUT_BYTES);
    }

    #[cfg(windows)]
    #[test]
    fn cmd_success_and_exit_code_are_reported() {
        let ok = execute(&task("echo command-agent-ok"));
        assert_eq!(ok.status, "succeeded");
        assert!(ok.stdout.contains("command-agent-ok"));
        let chinese = execute(&task("echo 中文输出"));
        assert!(chinese.stdout.contains("中文输出"));
        let fail = execute(&task("exit 7"));
        assert_eq!(fail.status, "failed");
        assert_eq!(fail.exit_code, Some(7));
    }

    #[cfg(windows)]
    #[test]
    fn powershell_output_is_captured() {
        let mut ps = task("$PSVersionTable.PSVersion.ToString()");
        ps.shell = "powershell".to_string();
        let result = execute(&ps);
        assert_eq!(result.status, "succeeded", "{}", result.stderr);
        assert!(!result.stdout.trim().is_empty());
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_command_roundtrip() {
        let server = yunhuan_core::quic::endpoint::server("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let accept = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (send, mut recv) = conn.accept_bi().await.unwrap();
            let kind = yunhuan_core::quic::clipstream::read_stream_header(&mut recv)
                .await
                .unwrap();
            assert_eq!(kind, commandstream::COMMAND_STREAM_KIND);
            handle_stream(send, recv).await;
            let _ = release_rx.await;
        });
        let client = yunhuan_core::quic::endpoint::client_insecure().unwrap();
        let conn = client.connect(addr, "punktfunk").unwrap().await.unwrap();
        let response = commandstream::send_command(&conn, &task("echo quic-command-ok"))
            .await
            .unwrap();
        assert_eq!(response.status, "succeeded");
        assert!(response.stdout.contains("quic-command-ok"));
        let _ = release_tx.send(());
        accept.await.unwrap();
        drop(conn);
    }

    #[cfg(windows)]
    #[test]
    fn a_hung_command_times_out() {
        let mut hanging = task("ping -n 10 127.0.0.1 >nul");
        hanging.timeout_sec = 1;
        let result = execute(&hanging);
        assert_eq!(result.status, "timeout");
        assert!(result.duration_ms < 8_000);
    }
}
