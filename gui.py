import tkinter as tk
import os


class SOCDashboard(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("SOC Monitoring Gold Tier Dashboard")
        self.geometry("1200x700")
        self.configure(bg="black")

        # Absolute log file path
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.log_file = os.path.join(self.base_dir, "soc_logs.txt")

        self.log_box = tk.Text(
            self,
            bg="black",
            fg="lime",
            insertbackground="white",
            font=("Consolas", 11),
            wrap="word"
        )
        self.log_box.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.log_box.insert(tk.END, "🛡️ SOC Dashboard initialized...\n")
        self.log_box.config(state="disabled")

        self.after(1000, self.update_logs)

    def update_logs(self):
        try:
            if os.path.exists(self.log_file):
                with open(self.log_file, "r", encoding="utf-8") as f:
                    logs = f.read()
            else:
                logs = "Waiting for logs to be created...\n"

            self.log_box.config(state="normal")
            self.log_box.delete("1.0", tk.END)
            self.log_box.insert(tk.END, logs)
            self.log_box.see(tk.END)
            self.log_box.config(state="disabled")

        except Exception as e:
            self.log_box.config(state="normal")
            self.log_box.delete("1.0", tk.END)
            self.log_box.insert(tk.END, f"Dashboard error: {e}\n")
            self.log_box.config(state="disabled")

        self.after(1000, self.update_logs)


def start_gui():
    app = SOCDashboard()
    app.mainloop()