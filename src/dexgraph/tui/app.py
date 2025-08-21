"""Main TUI application for DexGraph."""

from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import (
    Header, Footer, Static, Button, DataTable, 
    TabbedContent, TabPane, TextLog, Input, Select
)
from textual.reactive import reactive
from textual import on

from ..core.database import db
from ..core.config import config


class ProjectsTab(Static):
    """Projects management tab."""
    
    def compose(self) -> ComposeResult:
        yield Container(
            Static("Projects", classes="tab-title"),
            DataTable(id="projects-table"),
            Horizontal(
                Button("Create Project", id="create-project", variant="primary"),
                Button("Refresh", id="refresh-projects"),
                classes="button-row"
            ),
            classes="tab-content"
        )
    
    def on_mount(self) -> None:
        """Initialize the projects tab."""
        self.refresh_projects()
    
    def refresh_projects(self) -> None:
        """Refresh the projects table."""
        table = self.query_one("#projects-table", DataTable)
        table.clear(columns=True)
        
        table.add_columns("ID", "Name", "Description", "Created", "Updated")
        
        try:
            projects = db.list_projects()
            for project in projects:
                table.add_row(
                    str(project.id),
                    project.name,
                    project.description or "",
                    project.created_at.strftime("%Y-%m-%d %H:%M"),
                    project.updated_at.strftime("%Y-%m-%d %H:%M")
                )
        except Exception as e:
            self.app.notify(f"Error loading projects: {e}", severity="error")
    
    @on(Button.Pressed, "#create-project")
    def create_project(self) -> None:
        """Handle create project button."""
        self.app.push_screen("create_project")
    
    @on(Button.Pressed, "#refresh-projects")
    def refresh_button(self) -> None:
        """Handle refresh button."""
        self.refresh_projects()


class AnalysisTab(Static):
    """Analysis management tab."""
    
    def compose(self) -> ComposeResult:
        yield Container(
            Static("Analysis", classes="tab-title"),
            Horizontal(
                Select([("Select Project", "")], id="project-select"),
                Button("New Analysis", id="new-analysis", variant="primary"),
                classes="control-row"
            ),
            DataTable(id="analysis-table"),
            classes="tab-content"
        )
    
    def on_mount(self) -> None:
        """Initialize the analysis tab."""
        self.refresh_project_select()
        self.refresh_analysis()
    
    def refresh_project_select(self) -> None:
        """Refresh the project selector."""
        select = self.query_one("#project-select", Select)
        
        try:
            projects = db.list_projects()
            options = [("Select Project", "")]
            options.extend([(project.name, str(project.id)) for project in projects])
            select.set_options(options)
        except Exception as e:
            self.app.notify(f"Error loading projects: {e}", severity="error")
    
    def refresh_analysis(self) -> None:
        """Refresh the analysis table."""
        table = self.query_one("#analysis-table", DataTable)
        table.clear(columns=True)
        
        table.add_columns("ID", "Project", "Name", "Status", "Start Time", "Logs")
        
        # TODO: Load analysis runs
        table.add_row("1", "Demo Project", "Test Analysis", "completed", "2025-08-19 14:30", "1,234")


class ConfigTab(Static):
    """Configuration tab."""
    
    def compose(self) -> ComposeResult:
        yield Container(
            Static("Configuration", classes="tab-title"),
            Vertical(
                Static("LLM Settings", classes="section-title"),
                Horizontal(
                    Static("Provider:", classes="label"),
                    Select([("OpenAI", "openai"), ("Anthropic", "anthropic"), ("Local", "local")], 
                          value=config.llm.provider, id="llm-provider"),
                    classes="setting-row"
                ),
                Horizontal(
                    Static("Model:", classes="label"),
                    Input(value=config.llm.model, id="llm-model"),
                    classes="setting-row"
                ),
                Static("Database Settings", classes="section-title"),
                Horizontal(
                    Static("URL:", classes="label"),
                    Input(value=config.database.url, id="db-url"),
                    classes="setting-row"
                ),
                Button("Save Configuration", id="save-config", variant="primary"),
                classes="config-form"
            ),
            classes="tab-content"
        )
    
    @on(Button.Pressed, "#save-config")
    def save_config(self) -> None:
        """Save configuration changes."""
        try:
            # Update configuration from form
            llm_provider = self.query_one("#llm-provider", Select).value
            llm_model = self.query_one("#llm-model", Input).value
            db_url = self.query_one("#db-url", Input).value
            
            config.llm.provider = llm_provider
            config.llm.model = llm_model
            config.database.url = db_url
            
            config.save_config()
            self.app.notify("Configuration saved successfully", severity="information")
            
        except Exception as e:
            self.app.notify(f"Error saving configuration: {e}", severity="error")


class LogsTab(Static):
    """Live logs and analysis output."""
    
    def compose(self) -> ComposeResult:
        yield Container(
            Static("Analysis Logs", classes="tab-title"),
            TextLog(id="logs-output", auto_scroll=True),
            Horizontal(
                Button("Clear Logs", id="clear-logs"),
                Button("Export Logs", id="export-logs"),
                classes="button-row"
            ),
            classes="tab-content"
        )
    
    def on_mount(self) -> None:
        """Initialize the logs tab."""
        logs = self.query_one("#logs-output", TextLog)
        logs.write("DexGraph initialized")
        logs.write("Ready for analysis...")
    
    @on(Button.Pressed, "#clear-logs")
    def clear_logs(self) -> None:
        """Clear the logs output."""
        logs = self.query_one("#logs-output", TextLog)
        logs.clear()
        logs.write("Logs cleared")
    
    @on(Button.Pressed, "#export-logs")
    def export_logs(self) -> None:
        """Export logs to file."""
        self.app.notify("Log export not yet implemented", severity="warning")


class DexGraphApp(App):
    """Main DexGraph TUI application."""
    
    CSS_PATH = "app.tcss"
    TITLE = "DexGraph - AI-Powered Security Log Analysis"
    
    def compose(self) -> ComposeResult:
        """Create the app layout."""
        yield Header()
        yield Container(
            TabbedContent(
                TabPane("Projects", ProjectsTab(), id="projects"),
                TabPane("Analysis", AnalysisTab(), id="analysis"),
                TabPane("Configuration", ConfigTab(), id="config"),
                TabPane("Logs", LogsTab(), id="logs"),
                initial="projects"
            ),
            id="main-container"
        )
        yield Footer()
    
    def on_mount(self) -> None:
        """Initialize the application."""
        try:
            # Initialize database
            db.create_tables()
            self.notify("DexGraph TUI initialized", severity="information")
        except Exception as e:
            self.notify(f"Initialization error: {e}", severity="error")