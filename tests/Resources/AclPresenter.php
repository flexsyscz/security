<?php declare(strict_types=1);

namespace Tests\Resources;

use Flexsyscz\Security\Authorizator\Attributes\RequiredPermission;
use Flexsyscz\Security\Authorizator\Privilege;
use Flexsyscz\Security\Authorizator\Traits\AccessControlList;
use Nette;


#[RequiredPermission(Privilege::View)]
final class AclPresenter extends TestPresenter implements Nette\Security\Resource
{
	use AccessControlList;

	/** @var list<string> */
	public array $flashErrors = [];


	public function getResourceId(): string
	{
		return 'article';
	}


	public function flashError(string $message): void
	{
		$this->flashErrors[] = $message;
	}


	public function actionDefault(): void
	{
	}


	#[RequiredPermission('delete')]
	public function actionDelete(): void
	{
	}


	#[RequiredPermission(Privilege::Update)]
	#[RequiredPermission(Privilege::Create)]
	public function actionEdit(): void
	{
	}


	#[RequiredPermission('delete')]
	public function handleRemove(): void
	{
	}


	public function handleRefresh(): void
	{
	}


	#[RequiredPermission(privilege: 'delete')]
	protected function createComponentGrid(): Nette\Application\UI\Control
	{
		return new class extends Nette\Application\UI\Control {
		};
	}


	protected function createComponentList(): Nette\Application\UI\Control
	{
		return new class extends Nette\Application\UI\Control {
		};
	}
}
